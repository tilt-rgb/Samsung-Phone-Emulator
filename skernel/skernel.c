/* skernel P2 prototype: ELF loader + seccomp-notify supervisor with
 * execve re-entry, identity lies and path translation.
 *
 * Original code written for the skernel exploration (MIT tree). Runs
 * guest programs (Samsung stock userspace) from an extracted rootfs
 * without execve()ing them: a child maps the guest ELF + PT_INTERP
 * interpreter into anonymous memory (bypassing Android W^X on
 * app-writable storage), installs a seccomp filter reporting syscalls
 * to the supervisor via SECCOMP_RET_USER_NOTIF, and jumps to the
 * interpreter. The supervisor logs syscalls, rewrites guest paths into
 * the rootfs (absolute and relative, tracking per-process guest cwd),
 * fakes identity (uid/gid/uname), serves fake /proc files and guest
 * properties, and CONTINUEs everything else in the host kernel.
 *
 * execve: the filter returns SECCOMP_RET_TRAP for execve/execveat, so
 * the kernel delivers SIGSYS to a handler we installed in the guest
 * process before jumping. The handler (raw syscalls only -- guest TLS
 * is bionic's by then, so no libc/errno/malloc) re-runs our ELF loader
 * in-process and jumps to the new image. Same PID, so the guest
 * parent's wait4() semantics are real. Its own openat/stat/readlink
 * syscalls carry a magic dirfd so the supervisor treats their paths
 * as host paths and does not rewrite them into the rootfs again.
 *
 * Usage: skernel [--log FILE] [--timeout SEC] [--uid N] [--gid N]
 *                [--no-seccomp] ROOTFS GUEST_PROG [ARGS...]
 */
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/ioctl.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef SECCOMP_FILTER_FLAG_NEW_LISTENER
#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 3)
#endif
#ifndef SECCOMP_RET_USER_NOTIF
#define SECCOMP_RET_USER_NOTIF 0x7fc00000U
#endif
#ifndef SECCOMP_IOCTL_NOTIF_RECV
#define SECCOMP_IOCTL_NOTIF_RECV 0xc0502100UL
#define SECCOMP_IOCTL_NOTIF_SEND 0xc0182101UL
#define SECCOMP_IOCTL_NOTIF_ADDFD 0x40182103UL
#endif
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef PR_SET_CHILD_SUBREAPER
#define PR_SET_CHILD_SUBREAPER 36
#endif

/* Magic dirfd marking the exec handler's own host-path syscalls. */
#define MAGIC_DIRFD (-0x534b)
#define SHARED_MAGIC 0x534b524eU /* "SKRN" */

struct shared_page {
    uint32_t magic;
    uint32_t exec_count;
    char exe[256];  /* current guest exe path (handler updates) */
    char cwd[256];  /* current guest cwd (supervisor updates) */
};

static char g_rootfs[PATH_MAX];
static FILE *g_log;
static int g_timeout_sec = 30; /* watchdog; 0 disables */
static int g_no_seccomp = 0;
static int g_uid = 0, g_gid = 0; /* fake guest identity */
static struct shared_page *g_shared;
static volatile int g_in_handler = 0; /* guest process only */
int g_pre_filter = 0; /* initial load, before filter exists */
static volatile sig_atomic_t g_sigchld = 0;
static uintptr_t g_hwcap, g_hwcap2, g_sysinfo_ehdr;
static void on_sigchld(int sig) { (void)sig; g_sigchld = 1; }

/* ------------------------------------------------------------------ */
/* raw syscalls (safe in the SIGSYS handler: no TLS, no errno)         */
/* ------------------------------------------------------------------ */
static long raw_syscall6(long nr, long a, long b, long c, long d, long e,
                         long f) {
#if defined(__aarch64__)
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc 0" : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory");
    return x0;
#elif defined(__x86_64__)
    long ret;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    __asm__ volatile("syscall" : "=a"(ret)
                     : "a"(nr), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8),
                       "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
#else
#error "unsupported arch"
#endif
}
#define RS_1(nr,a) raw_syscall6(nr,a,0,0,0,0,0)
#define RS_2(nr,a,b) raw_syscall6(nr,a,b,0,0,0,0)
#define RS_3(nr,a,b,c) raw_syscall6(nr,a,b,c,0,0,0)
#define RS_4(nr,a,b,c,d) raw_syscall6(nr,a,b,c,d,0,0)
#define RS_5(nr,a,b,c,d,e) raw_syscall6(nr,a,b,c,d,e,0)
#define RS_6(nr,a,b,c,d,e,f) raw_syscall6(nr,a,b,c,d,e,f)
#define RS_PICK(_1,_2,_3,_4,_5,_6,_7,NAME,...) NAME
#define RS(...) RS_PICK(__VA_ARGS__,RS_6,RS_5,RS_4,RS_3,RS_2,RS_1)(__VA_ARGS__)

/* Minimal string helpers that do not touch TLS/errno. The compiler may
 * still emit memcpy/memset calls; those are plain code in our static
 * binary and safe. Avoid strlen etc. in handler paths anyway. */
static size_t xstrlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
static int xstrcmp(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return (unsigned char)*a - (unsigned char)*b;
}
static int xstrncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i] || !a[i])
            return (unsigned char)a[i] - (unsigned char)b[i];
    }
    return 0;
}
static void xstrcpy(char *dst, const char *src, size_t cap) {
    size_t i = 0;
    if (!cap) return;
    while (src[i] && i + 1 < cap) { dst[i] = src[i]; i++; }
    dst[i] = 0;
}
static void xstrcat(char *dst, const char *src, size_t cap) {
    size_t n = xstrlen(dst);
    if (n < cap) xstrcpy(dst + n, src, cap - n);
}

/* ------------------------------------------------------------------ */
/* small helpers (supervisor / pre-jump child; libc OK)                */
/* ------------------------------------------------------------------ */
static void die(const char *msg) {
    fprintf(stderr, "skernel: %s: %s\n", msg, strerror(errno));
    _exit(127);
}

static int send_fd(int sock, int fd) {
    char buf[CMSG_SPACE(sizeof(int))];
    struct iovec io = { .iov_base = (void *)"F", .iov_len = 1 };
    struct msghdr msg = { .msg_iov = &io, .msg_iovlen = 1,
                          .msg_control = buf, .msg_controllen = sizeof(buf) };
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &fd, sizeof(int));
    return sendmsg(sock, &msg, 0) < 0 ? -1 : 0;
}

static int recv_fd(int sock) {
    char buf[CMSG_SPACE(sizeof(int))], data;
    struct iovec io = { .iov_base = &data, .iov_len = 1 };
    struct msghdr msg = { .msg_iov = &io, .msg_iovlen = 1,
                          .msg_control = buf, .msg_controllen = sizeof(buf) };
    if (recvmsg(sock, &msg, 0) < 0) return -1;
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (!c || c->cmsg_type != SCM_RIGHTS) return -1;
    int fd;
    memcpy(&fd, CMSG_DATA(c), sizeof(int));
    return fd;
}

/* ------------------------------------------------------------------ */
/* guest path resolution (shared by supervisor and exec handler)       */
/* ------------------------------------------------------------------ */
/* Is host path a symlink? Uses magic-dirfd raw syscall in handler. */
static int host_is_symlink(const char *host, char *target, size_t cap) {
    if (g_in_handler) {
        long n = RS(__NR_readlinkat, MAGIC_DIRFD, (long)host, (long)target,
                    (long)cap - 1);
        if (n < 0) return 0;
        target[n] = 0;
        return 1;
    }
    ssize_t n = readlink(host, target, cap - 1);
    if (n < 0) return 0;
    target[n] = 0;
    return 1;
}

/* Resolve guest absolute path to host path inside rootfs, following
 * guest symlinks component-wise. Returns 0 on success. */
static int resolve_guest_buf(const char *guest, int final_nofollow,
                             char *out, size_t cap) {
    char cur[PATH_MAX];
    xstrcpy(cur, guest, sizeof(cur));
    for (int hops = 0; hops < 40; hops++) {
        char work[PATH_MAX], prefix[PATH_MAX] = "";
        xstrcpy(work, cur, sizeof(work));
        int restarted = 0;
        char *p = work;
        while (*p) {
            while (*p == '/') p++;
            if (!*p) break;
            char *comp = p;
            while (*p && *p != '/') p++;
            int is_final = (*p == 0);
            char saved = *p;
            *p = 0;
            char *rest = is_final ? (char *)"" : p + 1;
            char next_prefix[PATH_MAX];
            xstrcpy(next_prefix, prefix, sizeof(next_prefix));
            xstrcat(next_prefix, "/", sizeof(next_prefix));
            xstrcat(next_prefix, comp, sizeof(next_prefix));
            char hpath[PATH_MAX];
            xstrcpy(hpath, g_rootfs, sizeof(hpath));
            xstrcat(hpath, next_prefix, sizeof(hpath));
            char target[PATH_MAX];
            if (!(is_final && final_nofollow) &&
                host_is_symlink(hpath, target, sizeof(target))) {
                char rebuilt[PATH_MAX];
                if (target[0] == '/') {
                    xstrcpy(rebuilt, target, sizeof(rebuilt));
                } else {
                    xstrcpy(rebuilt, prefix, sizeof(rebuilt));
                    xstrcat(rebuilt, "/", sizeof(rebuilt));
                    xstrcat(rebuilt, target, sizeof(rebuilt));
                }
                if (!is_final) {
                    xstrcat(rebuilt, "/", sizeof(rebuilt));
                    xstrcat(rebuilt, rest, sizeof(rebuilt));
                }
                xstrcpy(cur, rebuilt, sizeof(cur));
                restarted = 1;
                break;
            }
            xstrcpy(prefix, next_prefix, sizeof(prefix));
            if (saved) p++;
            else break;
        }
        if (!restarted) {
            xstrcpy(out, g_rootfs, cap);
            xstrcat(out, cur, cap);
            return 0;
        }
    }
    return -ELOOP;
}

/* Normalize guest path (join base if relative, collapse . and ..,
 * clamp at /). out is absolute guest path. */
static void normalize_guest(const char *base, const char *path, char *out,
                            size_t cap) {
    char joined[PATH_MAX];
    if (path[0] == '/') {
        xstrcpy(joined, path, sizeof(joined));
    } else {
        xstrcpy(joined, base[0] ? base : "/", sizeof(joined));
        xstrcat(joined, "/", sizeof(joined));
        xstrcat(joined, path, sizeof(joined));
    }
    char result[PATH_MAX] = "";
    char *p = joined;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        char *comp = p;
        while (*p && *p != '/') p++;
        char saved = *p;
        *p = 0;
        if (!xstrcmp(comp, ".")) {
            /* skip */
        } else if (!xstrcmp(comp, "..")) {
            char *slash = strrchr(result, '/');
            if (slash) *slash = 0;
        } else {
            xstrcat(result, "/", sizeof(result));
            xstrcat(result, comp, sizeof(result));
        }
        if (saved) p++;
        else break;
    }
    xstrcpy(out, result[0] ? result : "/", cap);
}

/* ------------------------------------------------------------------ */
/* ELF loader (no malloc/stdio: usable from the SIGSYS handler)        */
/* ------------------------------------------------------------------ */
struct loaded {
    uintptr_t base, entry, phdr;
    int phnum;
    char interp[PATH_MAX];
};

/* Read whole host file into anonymous memory. Returns ptr or NULL,
 * sets *err to -errno. */
static void *read_file_raw(const char *host_path, size_t *len, int *err) {
    long fd = RS(__NR_openat, g_pre_filter ? AT_FDCWD : MAGIC_DIRFD,
                 (long)host_path,
                 O_RDONLY | O_CLOEXEC);
    if (fd < 0) { *err = (int)fd; return NULL; }
    long size = RS(__NR_lseek, fd, 0, SEEK_END);
    if (size < 0) { *err = (int)size; RS(__NR_close, fd); return NULL; }
    RS(__NR_lseek, fd, 0, SEEK_SET);
    long mem = RS(__NR_mmap, 0, size ? size : 4096, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem < 0 && mem > -4096) { *err = (int)mem; RS(__NR_close, fd); return NULL; }
    size_t off = 0;
    while (off < (size_t)size) {
        long n = RS(__NR_read, fd, mem + (long)off, (long)(size - off));
        if (n <= 0) {
            *err = n < 0 ? (int)n : -EIO;
            RS(__NR_munmap, mem, size ? size : 4096);
            RS(__NR_close, fd);
            return NULL;
        }
        off += n;
    }
    RS(__NR_close, fd);
    *len = size;
    return (void *)mem;
}

/* Map ELF64 image into anonymous memory, copy segments, mprotect to
 * final perms. No file-backed PROT_EXEC mapping is ever created. */
static int load_elf_raw(const char *host_path, struct loaded *out) {
    size_t len;
    int err = 0;
    unsigned char *img = read_file_raw(host_path, &len, &err);
    if (!img) return err;
    if (len < sizeof(Elf64_Ehdr) || memcmp(img, ELFMAG, SELFMAG) != 0 ||
        img[EI_CLASS] != ELFCLASS64) {
        RS(__NR_munmap, (long)img, (long)len);
        return -ENOEXEC;
    }
    Elf64_Ehdr *eh = (Elf64_Ehdr *)img;
    Elf64_Phdr *ph = (Elf64_Phdr *)(img + eh->e_phoff);
    uintptr_t lo = UINTPTR_MAX, hi = 0;
    memset(out, 0, sizeof(*out));
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD) {
            uintptr_t a = ph[i].p_vaddr & ~0xfffUL;
            uintptr_t b = ph[i].p_vaddr + ph[i].p_memsz;
            if (a < lo) lo = a;
            if (b > hi) hi = b;
        } else if (ph[i].p_type == PT_INTERP) {
            size_t n = ph[i].p_filesz < sizeof(out->interp) - 1
                           ? ph[i].p_filesz : sizeof(out->interp) - 1;
            memcpy(out->interp, img + ph[i].p_offset, n);
            out->interp[n] = 0;
        }
    }
    if (lo == UINTPTR_MAX) { RS(__NR_munmap, (long)img, (long)len); return -ENOEXEC; }
    size_t span = hi - lo;
    int fixed = (eh->e_type == ET_EXEC);
    long mem = RS(__NR_mmap, fixed ? (long)lo : 0, (long)span,
                  PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS | (fixed ? MAP_FIXED_NOREPLACE : 0),
                  -1, 0);
    if (mem < 0 && mem > -4096) {
        RS(__NR_munmap, (long)img, (long)len);
        return (int)mem;
    }
    uintptr_t bias = (uintptr_t)mem - lo;
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD) continue;
        memcpy((void *)(bias + ph[i].p_vaddr), img + ph[i].p_offset,
               ph[i].p_filesz);
    }
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD) continue;
        int prot = 0;
        if (ph[i].p_flags & PF_R) prot |= PROT_READ;
        if (ph[i].p_flags & PF_W) prot |= PROT_WRITE;
        if (ph[i].p_flags & PF_X) prot |= PROT_EXEC;
        uintptr_t a = (bias + ph[i].p_vaddr) & ~0xfffUL;
        uintptr_t b = bias + ph[i].p_vaddr + ph[i].p_memsz;
        long r = RS(__NR_mprotect, (long)a, (long)(b - a), prot);
        if (r < 0) { RS(__NR_munmap, (long)img, (long)len); return (int)r; }
    }
    out->base = bias;
    out->entry = bias + eh->e_entry;
    out->phdr = bias + eh->e_phoff;
    out->phnum = eh->e_phnum;
    RS(__NR_munmap, (long)img, (long)len);
    return 0;
}

__attribute__((noreturn)) static void jump_to(uintptr_t entry, uintptr_t sp) {
    /* Pin sp/entry to registers the asm does not clobber (v1 bug:
     * entry allocated to x0, then zeroed, br to address 0). */
#if defined(__aarch64__)
    register uintptr_t rsp __asm__("x24") = sp;
    register uintptr_t rent __asm__("x25") = entry;
    __asm__ volatile("mov sp, x24\n\tmov x0, xzr\n\tmov x29, xzr\n\tmov x30, xzr\n\tbr x25\n"
                     :: "r"(rsp), "r"(rent) : "memory");
#elif defined(__x86_64__)
    register uintptr_t rsp __asm__("r12") = sp;
    register uintptr_t rent __asm__("r13") = entry;
    __asm__ volatile("mov %%r12, %%rsp\n\txor %%rbp, %%rbp\n\txor %%rdx, %%rdx\n\tjmp *%%r13\n"
                     :: "r"(rsp), "r"(rent) : "memory");
#endif
    __builtin_unreachable();
}

/* Build initial stack for a guest image. argv/envp are arrays of
 * pointers to strings in current memory; strings are copied.
 * Returns sp or 0 on failure (*err set). */
static uintptr_t build_stack(const struct loaded *prog,
                             const struct loaded *interp,
                             const char *execfn, char **argv, int argc,
                             char **envp, int envc, int *err) {
    size_t stack_size = 8 * 1024 * 1024;
    long mem = RS(__NR_mmap, 0, (long)stack_size, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (mem < 0 && mem > -4096) { *err = (int)mem; return 0; }
    char *sp = (char *)mem + stack_size;
    sp -= 16;
    long rfd = RS(__NR_openat, g_pre_filter ? AT_FDCWD : MAGIC_DIRFD,
                  (long)"/dev/urandom", O_RDONLY);
    if (rfd >= 0) { RS(__NR_read, rfd, (long)sp, 16); RS(__NR_close, rfd); }
    uintptr_t at_random = (uintptr_t)sp;
    /* string copies; pointer arrays on our own stack (bounded) */
    char *env_ptrs[512];
    char *arg_ptrs[512];
    if (envc > 510 || argc > 510) { *err = -E2BIG; return 0; }
    for (int i = 0; i < envc; i++) {
        size_t l = xstrlen(envp[i]) + 1;
        sp -= l;
        memcpy(sp, envp[i], l);
        env_ptrs[i] = sp;
    }
    /* ensure ANDROID_ROOT / PATH present */
    int has_root = 0, has_path = 0;
    for (int i = 0; i < envc; i++) {
        if (!xstrncmp(envp[i], "ANDROID_ROOT=", 13)) has_root = 1;
        if (!xstrncmp(envp[i], "PATH=", 5)) has_path = 1;
    }
    const char *extra[2] = { "ANDROID_ROOT=/system",
                             "PATH=/system/bin:/system/xbin" };
    if (!has_root) {
        size_t l = xstrlen(extra[0]) + 1;
        sp -= l; memcpy(sp, extra[0], l); env_ptrs[envc++] = sp;
    }
    if (!has_path) {
        size_t l = xstrlen(extra[1]) + 1;
        sp -= l; memcpy(sp, extra[1], l); env_ptrs[envc++] = sp;
    }
    for (int i = argc - 1; i >= 0; i--) {
        size_t l = xstrlen(argv[i]) + 1;
        sp -= l;
        memcpy(sp, argv[i], l);
        arg_ptrs[i] = sp;
    }
    size_t el = xstrlen(execfn) + 1;
    sp -= el;
    memcpy(sp, execfn, el);
    uintptr_t execfn_ptr = (uintptr_t)sp;
    sp = (char *)((uintptr_t)sp & ~0xfUL);
    struct { uintptr_t type, val; } auxv[] = {
        { AT_PHDR, prog->phdr }, { AT_PHENT, sizeof(Elf64_Phdr) },
        { AT_PHNUM, (uintptr_t)prog->phnum },
        { AT_PAGESZ, 4096 },
        { AT_BASE, prog->interp[0] ? interp->base : 0 },
        { AT_FLAGS, 0 }, { AT_ENTRY, prog->entry },
        { AT_UID, (uintptr_t)g_uid }, { AT_EUID, (uintptr_t)g_uid },
        { AT_GID, (uintptr_t)g_gid }, { AT_EGID, (uintptr_t)g_gid },
        { AT_SECURE, 0 }, { AT_RANDOM, at_random },
        { AT_HWCAP, g_hwcap },
        { AT_HWCAP2, g_hwcap2 },
        { AT_CLKTCK, 100 },
        { AT_EXECFN, execfn_ptr },
        { AT_SYSINFO_EHDR, g_sysinfo_ehdr },
        { AT_NULL, 0 },
    };
    int naux = sizeof(auxv) / sizeof(auxv[0]);
    size_t words = 1 + argc + 1 + envc + 1 + 2 * naux;
    if (words % 2) sp -= sizeof(uintptr_t);
    sp -= words * sizeof(uintptr_t);
    uintptr_t *w = (uintptr_t *)sp;
    int k = 0;
    w[k++] = argc;
    for (int i = 0; i < argc; i++) w[k++] = (uintptr_t)arg_ptrs[i];
    w[k++] = 0;
    for (int i = 0; i < envc; i++) w[k++] = (uintptr_t)env_ptrs[i];
    w[k++] = 0;
    for (int i = 0; i < naux; i++) { w[k++] = auxv[i].type; w[k++] = auxv[i].val; }
    return (uintptr_t)sp;
}

/* ------------------------------------------------------------------ */
/* execve re-entry: SIGSYS handler inside the guest process            */
/* ------------------------------------------------------------------ */
/* Close fds with FD_CLOEXEC (execve semantics). Enumerate via
 * /proc/self/fd with magic dirfd; fall back to a bounded scan. */
static void close_cloexec_fds(void) {
    long dfd = RS(__NR_openat, MAGIC_DIRFD, (long)"/proc/self/fd",
                  O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        char buf[8192];
        for (;;) {
            long n = RS(__NR_getdents64, dfd, (long)buf, sizeof(buf));
            if (n <= 0) break;
            long off = 0;
            while (off < n) {
                /* struct linux_dirent64: ino(8) off(8) reclen(2) type(1) name */
                unsigned short reclen;
                memcpy(&reclen, buf + off + 16, 2);
                const char *name = buf + off + 19;
                if (name[0] >= '0' && name[0] <= '9') {
                    int fd = 0;
                    for (const char *s = name; *s >= '0' && *s <= '9'; s++)
                        fd = fd * 10 + (*s - '0');
                    if (fd != dfd && fd > 2) {
                        long fl = RS(__NR_fcntl, fd, F_GETFD);
                        if (fl >= 0 && (fl & FD_CLOEXEC))
                            RS(__NR_close, fd);
                    }
                }
                off += reclen;
            }
        }
        RS(__NR_close, dfd);
        return;
    }
    for (int fd = 3; fd < 1024; fd++) {
        long fl = RS(__NR_fcntl, fd, F_GETFD);
        if (fl >= 0 && (fl & FD_CLOEXEC)) RS(__NR_close, fd);
    }
}

/* Reset caught signals to SIG_DFL (execve semantics), keeping our
 * SIGSYS handler and ignored signals. Raw rt_sigaction with kernel
 * struct layout {handler, flags, restorer, mask[1]}. */
static void reset_signals(void) {
    struct { void *handler; unsigned long flags; void *restorer;
             unsigned long mask[1]; } act, old;
    for (int sig = 1; sig < 32; sig++) {
        if (sig == SIGKILL || sig == SIGSTOP || sig == SIGSYS) continue;
        memset(&act, 0, sizeof(act));
        memset(&old, 0, sizeof(old));
        if (RS(__NR_rt_sigaction, sig, 0, (long)&old, 8) < 0) continue;
        if (old.handler != NULL && old.handler != (void *)1 /*SIG_IGN*/) {
            act.handler = NULL; /* SIG_DFL */
            RS(__NR_rt_sigaction, sig, (long)&act, 0, 8);
        }
    }
}

/* Core exec: load guest program at guest_abs path and jump.
 * argv/envp point into current (old) memory. Returns -errno on
 * failure with old image intact. */
static int guest_exec(const char *guest_abs, char **argv, char **envp,
                      int depth) {
    if (depth > 4) return -ELOOP;
    char host[PATH_MAX];
    int r = resolve_guest_buf(guest_abs, 0, host, sizeof(host));
    if (r < 0) return r;
    /* script? */
    size_t len;
    int err = 0;
    unsigned char *head = read_file_raw(host, &len, &err);
    if (!head) return err;
    int is_script = len >= 2 && head[0] == '#' && head[1] == '!';
    char interp_line[256] = "";
    if (is_script) {
        size_t i = 2, j = 0;
        while (i < len && head[i] != '\n' && j + 1 < sizeof(interp_line))
            interp_line[j++] = head[i++];
        interp_line[j] = 0;
    }
    RS(__NR_munmap, (long)head, (long)(len ? len : 4096));
    int argc = 0;
    while (argv && argv[argc]) argc++;
    int envc = 0;
    while (envp && envp[envc]) envc++;
    if (is_script) {
        /* parse "#!interp [arg]" */
        char *p = interp_line;
        while (*p == ' ' || *p == '\t') p++;
        char *interp = p;
        while (*p && *p != ' ' && *p != '\t') p++;
        char *iarg = NULL;
        if (*p) {
            *p++ = 0;
            while (*p == ' ' || *p == '\t') p++;
            if (*p) {
                iarg = p;
                while (*p && *p != ' ' && *p != '\t') p++;
                *p = 0;
            }
        }
        if (!*interp) return -ENOEXEC;
        char *new_argv[512];
        int n = 0;
        new_argv[n++] = interp;
        if (iarg) new_argv[n++] = iarg;
        new_argv[n++] = (char *)guest_abs;
        for (int i = 1; i < argc && n < 510; i++) new_argv[n++] = argv[i];
        new_argv[n] = NULL;
        char abs_interp[PATH_MAX];
        normalize_guest("/", interp, abs_interp, sizeof(abs_interp));
        return guest_exec(abs_interp, new_argv, envp, depth + 1);
    }
    struct loaded prog, interp;
    r = load_elf_raw(host, &prog);
    if (r < 0) return r;
    interp = prog;
    if (prog.interp[0]) {
        char host_interp[PATH_MAX];
        r = resolve_guest_buf(prog.interp, 0, host_interp, sizeof(host_interp));
        if (r < 0) return r;
        r = load_elf_raw(host_interp, &interp);
        if (r < 0) return r;
    }
    if (argc == 0) { /* execve with empty argv: synthesize argv[0] */
        static char *synth[2];
        synth[0] = (char *)guest_abs;
        synth[1] = NULL;
        argv = synth;
        argc = 1;
    }
    int serr = 0;
    uintptr_t sp = build_stack(&prog, &interp, guest_abs, argv, argc,
                               envp, envc, &serr);
    if (!sp) return serr;
    /* Point of no return: new image loaded. Apply execve semantics
     * we can, record new exe, unblock SIGSYS, jump. Old mappings
     * leak (documented P2 limitation). Other threads, if any, keep
     * running old code -- exec from a multithreaded guest is not
     * fully supported yet. */
    close_cloexec_fds();
    reset_signals();
    if (g_shared && g_shared->magic == SHARED_MAGIC) {
        xstrcpy(g_shared->exe, guest_abs, sizeof(g_shared->exe));
        g_shared->exec_count++;
    }
    unsigned long mask = 1UL << (SIGSYS - 1);
    RS(__NR_rt_sigprocmask, SIG_UNBLOCK, (long)&mask, 0, 8);
    jump_to(interp.entry, sp);
}

static void sigsys_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig; (void)info;
    ucontext_t *uc = (ucontext_t *)uctx;
    g_in_handler = 1;
#if defined(__aarch64__)
    long nr = uc->uc_mcontext.regs[8];
    long a0 = uc->uc_mcontext.regs[0];
    long a1 = uc->uc_mcontext.regs[1];
    long a2 = uc->uc_mcontext.regs[2];
    long a3 = uc->uc_mcontext.regs[3];
#elif defined(__x86_64__)
    long nr = uc->uc_mcontext.gregs[REG_RAX];
    long a0 = uc->uc_mcontext.gregs[REG_RDI];
    long a1 = uc->uc_mcontext.gregs[REG_RSI];
    long a2 = uc->uc_mcontext.gregs[REG_RDX];
    long a3 = uc->uc_mcontext.gregs[REG_R10];
#endif
    long result = -ENOSYS;
    if (nr == __NR_execve || nr == __NR_execveat) {
        const char *path = (const char *)(nr == __NR_execve ? a0 : a1);
        char **argv = (char **)(nr == __NR_execve ? a1 : a2);
        char **envp = (char **)(nr == __NR_execve ? a2 : a3);
        /* execveat dirfd other than AT_FDCWD: resolve relative to
         * guest cwd anyway (fd->path unknown in handler); absolute
         * paths, the common case, are exact. */
        char cwd[256] = "/";
        if (g_shared && g_shared->magic == SHARED_MAGIC && g_shared->cwd[0])
            xstrcpy(cwd, g_shared->cwd, sizeof(cwd));
        char guest_abs[PATH_MAX];
        if (path) {
            normalize_guest(cwd, path, guest_abs, sizeof(guest_abs));
            result = guest_exec(guest_abs, argv, envp, 0);
        } else {
            result = -EFAULT;
        }
    }
    g_in_handler = 0;
#if defined(__aarch64__)
    uc->uc_mcontext.regs[0] = result;
#elif defined(__x86_64__)
    uc->uc_mcontext.gregs[REG_RAX] = result;
#endif
}

/* ------------------------------------------------------------------ */
/* supervisor side                                                     */
/* ------------------------------------------------------------------ */
/* Full syscall name tables generated from kernel UAPI headers
 * (asm-generic/unistd.h for aarch64, asm/unistd_64.h for x86_64)
 * so log lines never show "?" for known syscalls. */
static const char *const g_syscall_names[] = {
#if defined(__aarch64__)
    [0] = "io_setup",
    [1] = "io_destroy",
    [2] = "io_submit",
    [3] = "io_cancel",
    [4] = "io_getevents",
    [5] = "setxattr",
    [6] = "lsetxattr",
    [7] = "fsetxattr",
    [8] = "getxattr",
    [9] = "lgetxattr",
    [10] = "fgetxattr",
    [11] = "listxattr",
    [12] = "llistxattr",
    [13] = "flistxattr",
    [14] = "removexattr",
    [15] = "lremovexattr",
    [16] = "fremovexattr",
    [17] = "getcwd",
    [18] = "lookup_dcookie",
    [19] = "eventfd2",
    [20] = "epoll_create1",
    [21] = "epoll_ctl",
    [22] = "epoll_pwait",
    [23] = "dup",
    [24] = "dup3",
    [26] = "inotify_init1",
    [27] = "inotify_add_watch",
    [28] = "inotify_rm_watch",
    [29] = "ioctl",
    [30] = "ioprio_set",
    [31] = "ioprio_get",
    [32] = "flock",
    [33] = "mknodat",
    [34] = "mkdirat",
    [35] = "unlinkat",
    [36] = "symlinkat",
    [37] = "linkat",
    [38] = "renameat",
    [39] = "umount2",
    [40] = "mount",
    [41] = "pivot_root",
    [42] = "nfsservctl",
    [47] = "fallocate",
    [48] = "faccessat",
    [49] = "chdir",
    [50] = "fchdir",
    [51] = "chroot",
    [52] = "fchmod",
    [53] = "fchmodat",
    [54] = "fchownat",
    [55] = "fchown",
    [56] = "openat",
    [57] = "close",
    [58] = "vhangup",
    [59] = "pipe2",
    [60] = "quotactl",
    [61] = "getdents64",
    [63] = "read",
    [64] = "write",
    [65] = "readv",
    [66] = "writev",
    [67] = "pread64",
    [68] = "pwrite64",
    [69] = "preadv",
    [70] = "pwritev",
    [72] = "pselect6",
    [73] = "ppoll",
    [74] = "signalfd4",
    [75] = "vmsplice",
    [76] = "splice",
    [77] = "tee",
    [78] = "readlinkat",
    [81] = "sync",
    [82] = "fsync",
    [83] = "fdatasync",
    [84] = "sync_file_range",
    [85] = "timerfd_create",
    [86] = "timerfd_settime",
    [87] = "timerfd_gettime",
    [88] = "utimensat",
    [89] = "acct",
    [90] = "capget",
    [91] = "capset",
    [92] = "personality",
    [93] = "exit",
    [94] = "exit_group",
    [95] = "waitid",
    [96] = "set_tid_address",
    [97] = "unshare",
    [98] = "futex",
    [99] = "set_robust_list",
    [100] = "get_robust_list",
    [101] = "nanosleep",
    [102] = "getitimer",
    [103] = "setitimer",
    [104] = "kexec_load",
    [105] = "init_module",
    [106] = "delete_module",
    [107] = "timer_create",
    [108] = "timer_gettime",
    [109] = "timer_getoverrun",
    [110] = "timer_settime",
    [111] = "timer_delete",
    [112] = "clock_settime",
    [113] = "clock_gettime",
    [114] = "clock_getres",
    [115] = "clock_nanosleep",
    [116] = "syslog",
    [117] = "ptrace",
    [118] = "sched_setparam",
    [119] = "sched_setscheduler",
    [120] = "sched_getscheduler",
    [121] = "sched_getparam",
    [122] = "sched_setaffinity",
    [123] = "sched_getaffinity",
    [124] = "sched_yield",
    [125] = "sched_get_priority_max",
    [126] = "sched_get_priority_min",
    [127] = "sched_rr_get_interval",
    [128] = "restart_syscall",
    [129] = "kill",
    [130] = "tkill",
    [131] = "tgkill",
    [132] = "sigaltstack",
    [133] = "rt_sigsuspend",
    [134] = "rt_sigaction",
    [135] = "rt_sigprocmask",
    [136] = "rt_sigpending",
    [137] = "rt_sigtimedwait",
    [138] = "rt_sigqueueinfo",
    [139] = "rt_sigreturn",
    [140] = "setpriority",
    [141] = "getpriority",
    [142] = "reboot",
    [143] = "setregid",
    [144] = "setgid",
    [145] = "setreuid",
    [146] = "setuid",
    [147] = "setresuid",
    [148] = "getresuid",
    [149] = "setresgid",
    [150] = "getresgid",
    [151] = "setfsuid",
    [152] = "setfsgid",
    [153] = "times",
    [154] = "setpgid",
    [155] = "getpgid",
    [156] = "getsid",
    [157] = "setsid",
    [158] = "getgroups",
    [159] = "setgroups",
    [160] = "uname",
    [161] = "sethostname",
    [162] = "setdomainname",
    [163] = "getrlimit",
    [164] = "setrlimit",
    [165] = "getrusage",
    [166] = "umask",
    [167] = "prctl",
    [168] = "getcpu",
    [169] = "gettimeofday",
    [170] = "settimeofday",
    [171] = "adjtimex",
    [172] = "getpid",
    [173] = "getppid",
    [174] = "getuid",
    [175] = "geteuid",
    [176] = "getgid",
    [177] = "getegid",
    [178] = "gettid",
    [179] = "sysinfo",
    [180] = "mq_open",
    [181] = "mq_unlink",
    [182] = "mq_timedsend",
    [183] = "mq_timedreceive",
    [184] = "mq_notify",
    [185] = "mq_getsetattr",
    [186] = "msgget",
    [187] = "msgctl",
    [188] = "msgrcv",
    [189] = "msgsnd",
    [190] = "semget",
    [191] = "semctl",
    [192] = "semtimedop",
    [193] = "semop",
    [194] = "shmget",
    [195] = "shmctl",
    [196] = "shmat",
    [197] = "shmdt",
    [198] = "socket",
    [199] = "socketpair",
    [200] = "bind",
    [201] = "listen",
    [202] = "accept",
    [203] = "connect",
    [204] = "getsockname",
    [205] = "getpeername",
    [206] = "sendto",
    [207] = "recvfrom",
    [208] = "setsockopt",
    [209] = "getsockopt",
    [210] = "shutdown",
    [211] = "sendmsg",
    [212] = "recvmsg",
    [213] = "readahead",
    [214] = "brk",
    [215] = "munmap",
    [216] = "mremap",
    [217] = "add_key",
    [218] = "request_key",
    [219] = "keyctl",
    [220] = "clone",
    [221] = "execve",
    [224] = "swapon",
    [225] = "swapoff",
    [226] = "mprotect",
    [227] = "msync",
    [228] = "mlock",
    [229] = "munlock",
    [230] = "mlockall",
    [231] = "munlockall",
    [232] = "mincore",
    [233] = "madvise",
    [234] = "remap_file_pages",
    [235] = "mbind",
    [236] = "get_mempolicy",
    [237] = "set_mempolicy",
    [238] = "migrate_pages",
    [239] = "move_pages",
    [240] = "rt_tgsigqueueinfo",
    [241] = "perf_event_open",
    [242] = "accept4",
    [243] = "recvmmsg",
    [244] = "arch_specific_syscall",
    [260] = "wait4",
    [261] = "prlimit64",
    [262] = "fanotify_init",
    [263] = "fanotify_mark",
    [264] = "name_to_handle_at",
    [265] = "open_by_handle_at",
    [266] = "clock_adjtime",
    [267] = "syncfs",
    [268] = "setns",
    [269] = "sendmmsg",
    [270] = "process_vm_readv",
    [271] = "process_vm_writev",
    [272] = "kcmp",
    [273] = "finit_module",
    [274] = "sched_setattr",
    [275] = "sched_getattr",
    [276] = "renameat2",
    [277] = "seccomp",
    [278] = "getrandom",
    [279] = "memfd_create",
    [280] = "bpf",
    [281] = "execveat",
    [282] = "userfaultfd",
    [283] = "membarrier",
    [284] = "mlock2",
    [285] = "copy_file_range",
    [286] = "preadv2",
    [287] = "pwritev2",
    [288] = "pkey_mprotect",
    [289] = "pkey_alloc",
    [290] = "pkey_free",
    [291] = "statx",
    [292] = "io_pgetevents",
    [293] = "rseq",
    [294] = "kexec_file_load",
    [403] = "clock_gettime64",
    [404] = "clock_settime64",
    [405] = "clock_adjtime64",
    [406] = "clock_getres_time64",
    [407] = "clock_nanosleep_time64",
    [408] = "timer_gettime64",
    [409] = "timer_settime64",
    [410] = "timerfd_gettime64",
    [411] = "timerfd_settime64",
    [412] = "utimensat_time64",
    [413] = "pselect6_time64",
    [414] = "ppoll_time64",
    [416] = "io_pgetevents_time64",
    [417] = "recvmmsg_time64",
    [418] = "mq_timedsend_time64",
    [419] = "mq_timedreceive_time64",
    [420] = "semtimedop_time64",
    [421] = "rt_sigtimedwait_time64",
    [422] = "futex_time64",
    [423] = "sched_rr_get_interval_time64",
    [424] = "pidfd_send_signal",
    [425] = "io_uring_setup",
    [426] = "io_uring_enter",
    [427] = "io_uring_register",
    [428] = "open_tree",
    [429] = "move_mount",
    [430] = "fsopen",
    [431] = "fsconfig",
    [432] = "fsmount",
    [433] = "fspick",
    [434] = "pidfd_open",
    [435] = "clone3",
    [436] = "close_range",
    [437] = "openat2",
    [438] = "pidfd_getfd",
    [439] = "faccessat2",
    [440] = "process_madvise",
    [441] = "epoll_pwait2",
    [442] = "mount_setattr",
    [443] = "quotactl_fd",
    [444] = "landlock_create_ruleset",
    [445] = "landlock_add_rule",
    [446] = "landlock_restrict_self",
    [447] = "memfd_secret",
    [448] = "process_mrelease",
    [449] = "futex_waitv",
    [450] = "set_mempolicy_home_node",
    [451] = "cachestat",
    [452] = "fchmodat2",
    [453] = "map_shadow_stack",
    [454] = "futex_wake",
    [455] = "futex_wait",
    [456] = "futex_requeue",
    [457] = "statmount",
    [458] = "listmount",
    [459] = "lsm_get_self_attr",
    [460] = "lsm_set_self_attr",
    [461] = "lsm_list_modules",
    [462] = "syscalls",
#elif defined(__x86_64__)
    [0] = "read",
    [1] = "write",
    [2] = "open",
    [3] = "close",
    [4] = "stat",
    [5] = "fstat",
    [6] = "lstat",
    [7] = "poll",
    [8] = "lseek",
    [9] = "mmap",
    [10] = "mprotect",
    [11] = "munmap",
    [12] = "brk",
    [13] = "rt_sigaction",
    [14] = "rt_sigprocmask",
    [15] = "rt_sigreturn",
    [16] = "ioctl",
    [17] = "pread64",
    [18] = "pwrite64",
    [19] = "readv",
    [20] = "writev",
    [21] = "access",
    [22] = "pipe",
    [23] = "select",
    [24] = "sched_yield",
    [25] = "mremap",
    [26] = "msync",
    [27] = "mincore",
    [28] = "madvise",
    [29] = "shmget",
    [30] = "shmat",
    [31] = "shmctl",
    [32] = "dup",
    [33] = "dup2",
    [34] = "pause",
    [35] = "nanosleep",
    [36] = "getitimer",
    [37] = "alarm",
    [38] = "setitimer",
    [39] = "getpid",
    [40] = "sendfile",
    [41] = "socket",
    [42] = "connect",
    [43] = "accept",
    [44] = "sendto",
    [45] = "recvfrom",
    [46] = "sendmsg",
    [47] = "recvmsg",
    [48] = "shutdown",
    [49] = "bind",
    [50] = "listen",
    [51] = "getsockname",
    [52] = "getpeername",
    [53] = "socketpair",
    [54] = "setsockopt",
    [55] = "getsockopt",
    [56] = "clone",
    [57] = "fork",
    [58] = "vfork",
    [59] = "execve",
    [60] = "exit",
    [61] = "wait4",
    [62] = "kill",
    [63] = "uname",
    [64] = "semget",
    [65] = "semop",
    [66] = "semctl",
    [67] = "shmdt",
    [68] = "msgget",
    [69] = "msgsnd",
    [70] = "msgrcv",
    [71] = "msgctl",
    [72] = "fcntl",
    [73] = "flock",
    [74] = "fsync",
    [75] = "fdatasync",
    [76] = "truncate",
    [77] = "ftruncate",
    [78] = "getdents",
    [79] = "getcwd",
    [80] = "chdir",
    [81] = "fchdir",
    [82] = "rename",
    [83] = "mkdir",
    [84] = "rmdir",
    [85] = "creat",
    [86] = "link",
    [87] = "unlink",
    [88] = "symlink",
    [89] = "readlink",
    [90] = "chmod",
    [91] = "fchmod",
    [92] = "chown",
    [93] = "fchown",
    [94] = "lchown",
    [95] = "umask",
    [96] = "gettimeofday",
    [97] = "getrlimit",
    [98] = "getrusage",
    [99] = "sysinfo",
    [100] = "times",
    [101] = "ptrace",
    [102] = "getuid",
    [103] = "syslog",
    [104] = "getgid",
    [105] = "setuid",
    [106] = "setgid",
    [107] = "geteuid",
    [108] = "getegid",
    [109] = "setpgid",
    [110] = "getppid",
    [111] = "getpgrp",
    [112] = "setsid",
    [113] = "setreuid",
    [114] = "setregid",
    [115] = "getgroups",
    [116] = "setgroups",
    [117] = "setresuid",
    [118] = "getresuid",
    [119] = "setresgid",
    [120] = "getresgid",
    [121] = "getpgid",
    [122] = "setfsuid",
    [123] = "setfsgid",
    [124] = "getsid",
    [125] = "capget",
    [126] = "capset",
    [127] = "rt_sigpending",
    [128] = "rt_sigtimedwait",
    [129] = "rt_sigqueueinfo",
    [130] = "rt_sigsuspend",
    [131] = "sigaltstack",
    [132] = "utime",
    [133] = "mknod",
    [134] = "uselib",
    [135] = "personality",
    [136] = "ustat",
    [137] = "statfs",
    [138] = "fstatfs",
    [139] = "sysfs",
    [140] = "getpriority",
    [141] = "setpriority",
    [142] = "sched_setparam",
    [143] = "sched_getparam",
    [144] = "sched_setscheduler",
    [145] = "sched_getscheduler",
    [146] = "sched_get_priority_max",
    [147] = "sched_get_priority_min",
    [148] = "sched_rr_get_interval",
    [149] = "mlock",
    [150] = "munlock",
    [151] = "mlockall",
    [152] = "munlockall",
    [153] = "vhangup",
    [154] = "modify_ldt",
    [155] = "pivot_root",
    [156] = "_sysctl",
    [157] = "prctl",
    [158] = "arch_prctl",
    [159] = "adjtimex",
    [160] = "setrlimit",
    [161] = "chroot",
    [162] = "sync",
    [163] = "acct",
    [164] = "settimeofday",
    [165] = "mount",
    [166] = "umount2",
    [167] = "swapon",
    [168] = "swapoff",
    [169] = "reboot",
    [170] = "sethostname",
    [171] = "setdomainname",
    [172] = "iopl",
    [173] = "ioperm",
    [174] = "create_module",
    [175] = "init_module",
    [176] = "delete_module",
    [177] = "get_kernel_syms",
    [178] = "query_module",
    [179] = "quotactl",
    [180] = "nfsservctl",
    [181] = "getpmsg",
    [182] = "putpmsg",
    [183] = "afs_syscall",
    [184] = "tuxcall",
    [185] = "security",
    [186] = "gettid",
    [187] = "readahead",
    [188] = "setxattr",
    [189] = "lsetxattr",
    [190] = "fsetxattr",
    [191] = "getxattr",
    [192] = "lgetxattr",
    [193] = "fgetxattr",
    [194] = "listxattr",
    [195] = "llistxattr",
    [196] = "flistxattr",
    [197] = "removexattr",
    [198] = "lremovexattr",
    [199] = "fremovexattr",
    [200] = "tkill",
    [201] = "time",
    [202] = "futex",
    [203] = "sched_setaffinity",
    [204] = "sched_getaffinity",
    [205] = "set_thread_area",
    [206] = "io_setup",
    [207] = "io_destroy",
    [208] = "io_getevents",
    [209] = "io_submit",
    [210] = "io_cancel",
    [211] = "get_thread_area",
    [212] = "lookup_dcookie",
    [213] = "epoll_create",
    [214] = "epoll_ctl_old",
    [215] = "epoll_wait_old",
    [216] = "remap_file_pages",
    [217] = "getdents64",
    [218] = "set_tid_address",
    [219] = "restart_syscall",
    [220] = "semtimedop",
    [221] = "fadvise64",
    [222] = "timer_create",
    [223] = "timer_settime",
    [224] = "timer_gettime",
    [225] = "timer_getoverrun",
    [226] = "timer_delete",
    [227] = "clock_settime",
    [228] = "clock_gettime",
    [229] = "clock_getres",
    [230] = "clock_nanosleep",
    [231] = "exit_group",
    [232] = "epoll_wait",
    [233] = "epoll_ctl",
    [234] = "tgkill",
    [235] = "utimes",
    [236] = "vserver",
    [237] = "mbind",
    [238] = "set_mempolicy",
    [239] = "get_mempolicy",
    [240] = "mq_open",
    [241] = "mq_unlink",
    [242] = "mq_timedsend",
    [243] = "mq_timedreceive",
    [244] = "mq_notify",
    [245] = "mq_getsetattr",
    [246] = "kexec_load",
    [247] = "waitid",
    [248] = "add_key",
    [249] = "request_key",
    [250] = "keyctl",
    [251] = "ioprio_set",
    [252] = "ioprio_get",
    [253] = "inotify_init",
    [254] = "inotify_add_watch",
    [255] = "inotify_rm_watch",
    [256] = "migrate_pages",
    [257] = "openat",
    [258] = "mkdirat",
    [259] = "mknodat",
    [260] = "fchownat",
    [261] = "futimesat",
    [262] = "newfstatat",
    [263] = "unlinkat",
    [264] = "renameat",
    [265] = "linkat",
    [266] = "symlinkat",
    [267] = "readlinkat",
    [268] = "fchmodat",
    [269] = "faccessat",
    [270] = "pselect6",
    [271] = "ppoll",
    [272] = "unshare",
    [273] = "set_robust_list",
    [274] = "get_robust_list",
    [275] = "splice",
    [276] = "tee",
    [277] = "sync_file_range",
    [278] = "vmsplice",
    [279] = "move_pages",
    [280] = "utimensat",
    [281] = "epoll_pwait",
    [282] = "signalfd",
    [283] = "timerfd_create",
    [284] = "eventfd",
    [285] = "fallocate",
    [286] = "timerfd_settime",
    [287] = "timerfd_gettime",
    [288] = "accept4",
    [289] = "signalfd4",
    [290] = "eventfd2",
    [291] = "epoll_create1",
    [292] = "dup3",
    [293] = "pipe2",
    [294] = "inotify_init1",
    [295] = "preadv",
    [296] = "pwritev",
    [297] = "rt_tgsigqueueinfo",
    [298] = "perf_event_open",
    [299] = "recvmmsg",
    [300] = "fanotify_init",
    [301] = "fanotify_mark",
    [302] = "prlimit64",
    [303] = "name_to_handle_at",
    [304] = "open_by_handle_at",
    [305] = "clock_adjtime",
    [306] = "syncfs",
    [307] = "sendmmsg",
    [308] = "setns",
    [309] = "getcpu",
    [310] = "process_vm_readv",
    [311] = "process_vm_writev",
    [312] = "kcmp",
    [313] = "finit_module",
    [314] = "sched_setattr",
    [315] = "sched_getattr",
    [316] = "renameat2",
    [317] = "seccomp",
    [318] = "getrandom",
    [319] = "memfd_create",
    [320] = "kexec_file_load",
    [321] = "bpf",
    [322] = "execveat",
    [323] = "userfaultfd",
    [324] = "membarrier",
    [325] = "mlock2",
    [326] = "copy_file_range",
    [327] = "preadv2",
    [328] = "pwritev2",
    [329] = "pkey_mprotect",
    [330] = "pkey_alloc",
    [331] = "pkey_free",
    [332] = "statx",
    [333] = "io_pgetevents",
    [334] = "rseq",
    [424] = "pidfd_send_signal",
    [425] = "io_uring_setup",
    [426] = "io_uring_enter",
    [427] = "io_uring_register",
    [428] = "open_tree",
    [429] = "move_mount",
    [430] = "fsopen",
    [431] = "fsconfig",
    [432] = "fsmount",
    [433] = "fspick",
    [434] = "pidfd_open",
    [435] = "clone3",
    [436] = "close_range",
    [437] = "openat2",
    [438] = "pidfd_getfd",
    [439] = "faccessat2",
    [440] = "process_madvise",
    [441] = "epoll_pwait2",
    [442] = "mount_setattr",
    [443] = "quotactl_fd",
    [444] = "landlock_create_ruleset",
    [445] = "landlock_add_rule",
    [446] = "landlock_restrict_self",
    [447] = "memfd_secret",
    [448] = "process_mrelease",
    [449] = "futex_waitv",
    [450] = "set_mempolicy_home_node",
    [451] = "cachestat",
    [452] = "fchmodat2",
    [453] = "map_shadow_stack",
    [454] = "futex_wake",
    [455] = "futex_wait",
    [456] = "futex_requeue",
    [457] = "statmount",
    [458] = "listmount",
    [459] = "lsm_get_self_attr",
    [460] = "lsm_set_self_attr",
    [461] = "lsm_list_modules",
#endif
};

static const char *syscall_name(int nr) {
    if (nr >= 0 && nr < (int)(sizeof(g_syscall_names)/sizeof(g_syscall_names[0])) &&
        g_syscall_names[nr])
        return g_syscall_names[nr];
    return "?";
}

static ssize_t child_read(pid_t pid, uintptr_t addr, void *buf, size_t len) {
    struct iovec local = { buf, len };
    struct iovec remote = { (void *)addr, len };
    return process_vm_readv(pid, &local, 1, &remote, 1, 0);
}
static ssize_t child_write(pid_t pid, uintptr_t addr, const void *buf,
                           size_t len) {
    struct iovec local = { (void *)buf, len };
    struct iovec remote = { (void *)addr, len };
    return process_vm_writev(pid, &local, 1, &remote, 1, 0);
}
static int child_read_str(pid_t pid, uintptr_t addr, char *buf, size_t cap) {
    size_t done = 0;
    while (done + 1 < cap) {
        size_t chunk = cap - 1 - done;
        if (chunk > 256) chunk = 256;
        ssize_t n = child_read(pid, addr + done, buf + done, chunk);
        if (n <= 0) return -1;
        for (ssize_t i = 0; i < n; i++)
            if (buf[done + i] == 0) return 0;
        done += n;
    }
    buf[cap - 1] = 0;
    return 0;
}

static void respond(int nfd, struct seccomp_notif *req, int64_t val,
                    int32_t error, uint32_t flags) {
    struct seccomp_notif_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.id = req->id;
    resp.val = val;
    resp.error = error;
    resp.flags = flags;
    if (ioctl(nfd, SECCOMP_IOCTL_NOTIF_SEND, &resp) < 0 && errno != ENOENT)
        fprintf(g_log, "skernel: NOTIF_SEND: %s\n", strerror(errno));
}
static void respond_continue(int nfd, struct seccomp_notif *req) {
    respond(nfd, req, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
}

/* Per-tracee state: guest cwd/exe and fd->guest-path for dirfd ops. */
#define MAX_TRACEE_FDS 64
struct tracee {
    pid_t pid;
    char cwd[PATH_MAX];
    char exe[PATH_MAX];
    struct { int fd; char path[PATH_MAX]; } fds[MAX_TRACEE_FDS];
    int nfds;
    struct tracee *next;
};
static struct tracee *g_tracees;
static char g_initial_exe[PATH_MAX] = "/system/bin/sh";

static struct tracee *get_tracee(pid_t pid) {
    for (struct tracee *t = g_tracees; t; t = t->next)
        if (t->pid == pid) return t;
    struct tracee *t = calloc(1, sizeof(*t));
    t->pid = pid;
    strcpy(t->cwd, "/");
    strcpy(t->exe, g_initial_exe);
    /* Inherit cwd/exe from the tracee's shared page (fork copies it,
     * exec handler updates exe, supervisor updates cwd on chdir). */
    if (g_shared) {
        struct shared_page sp;
        if (child_read(pid, (uintptr_t)g_shared, &sp, sizeof(sp)) ==
                (ssize_t)sizeof(sp) && sp.magic == SHARED_MAGIC) {
            if (sp.cwd[0]) snprintf(t->cwd, sizeof(t->cwd), "%s", sp.cwd);
            if (sp.exe[0]) snprintf(t->exe, sizeof(t->exe), "%s", sp.exe);
        }
    }
    t->next = g_tracees;
    g_tracees = t;
    return t;
}
static void tracee_record_fd(struct tracee *t, int fd, const char *guest) {
    for (int i = 0; i < t->nfds; i++)
        if (t->fds[i].fd == fd) {
            snprintf(t->fds[i].path, PATH_MAX, "%s", guest);
            return;
        }
    if (t->nfds < MAX_TRACEE_FDS) {
        t->fds[t->nfds].fd = fd;
        snprintf(t->fds[t->nfds].path, PATH_MAX, "%s", guest);
        t->nfds++;
    }
}
static const char *tracee_fd_path(struct tracee *t, int fd) {
    for (int i = 0; i < t->nfds; i++)
        if (t->fds[i].fd == fd) return t->fds[i].path;
    return NULL;
}
static void tracee_sync_shared(struct tracee *t) {
    if (!g_shared) return;
    struct shared_page sp;
    if (child_read(t->pid, (uintptr_t)g_shared, &sp, sizeof(sp)) ==
            (ssize_t)sizeof(sp) && sp.magic == SHARED_MAGIC && sp.exe[0])
        snprintf(t->exe, sizeof(t->exe), "%s", sp.exe);
}
static void tracee_push_cwd(struct tracee *t) {
    if (!g_shared) return;
    char buf[256];
    xstrcpy(buf, t->cwd, sizeof(buf));
    child_write(t->pid, (uintptr_t)g_shared + offsetof(struct shared_page, cwd),
                buf, sizeof(buf));
}

/* Classify a normalized guest absolute path. */
enum path_class { PC_ROOTFS, PC_PASSTHROUGH, PC_BLOCKED, PC_PROPS,
                  PC_FAKE_FILE };
static const char *fake_file_content(const char *guest, char *buf, size_t cap,
                                     struct tracee *t);
static enum path_class classify(const char *guest) {
    if (!strncmp(guest, "/dev/__properties__", 19) &&
        (guest[19] == 0 || guest[19] == '/'))
        return PC_PROPS;
    if (!strcmp(guest, "/dev/kvm") || !strcmp(guest, "/dev/binder") ||
        !strcmp(guest, "/dev/hwbinder") || !strcmp(guest, "/dev/vndbinder") ||
        !strcmp(guest, "/dev/ashmem") || !strncmp(guest, "/dev/binderfs", 13))
        return PC_BLOCKED; /* binder is P3; kvm never in sandbox */
    char buf[512];
    if (fake_file_content(guest, buf, sizeof(buf), NULL))
        return PC_FAKE_FILE;
    if (!strncmp(guest, "/proc/", 6) || !strcmp(guest, "/proc") ||
        !strncmp(guest, "/sys/", 5) || !strcmp(guest, "/sys") ||
        !strncmp(guest, "/dev/", 5) || !strcmp(guest, "/dev"))
        return PC_PASSTHROUGH;
    return PC_ROOTFS;
}

static const char *fake_file_content(const char *guest, char *buf, size_t cap,
                                     struct tracee *t) {
    if (!strcmp(guest, "/proc/cmdline")) {
        snprintf(buf, cap, "console=tty0 androidboot.hardware=qcom "
                 "androidboot.boot_devices=soc/1d84000.ufshc "
                 "androidboot.verifiedbootstate=green "
                 "androidboot.vbmeta.device_state=locked\n");
        return buf;
    }
    if (!strcmp(guest, "/proc/version")) {
        snprintf(buf, cap, "Linux version 5.15.148-android13-8-00001 "
                 "(build-user@build-host) (clang version 14.0.7) "
                 "#1 SMP PREEMPT\n");
        return buf;
    }
    if (!strcmp(guest, "/proc/sys/kernel/hostname") ||
        !strcmp(guest, "/proc/sys/kernel/ostype")) {
        snprintf(buf, cap, "%s\n",
                 strstr(guest, "hostname") ? "dm1q" : "Linux");
        return buf;
    }
    if (!strcmp(guest, "/proc/self/cmdline") ||
        !strcmp(guest, "/proc/thread-self/cmdline")) {
        /* NUL-terminated argv0; snprintf would stop at first NUL in
         * output handling, so build manually and return length via
         * caller special-case. Here: exe + NUL in buf. */
        const char *exe = t ? t->exe : g_initial_exe;
        size_t n = strlen(exe);
        if (n + 1 > cap) n = cap - 1;
        memcpy(buf, exe, n);
        buf[n] = 0;
        return buf;
    }
    return NULL;
}

/* Guest properties: implemented below (props section). Returns fd>=0
 * (memfd to ADDFD), -2 = not a props path, else -errno. */
static int props_serve(const char *guest_abs, int flags);
static void props_init(void);
static size_t g_props_area_size; /* defined in props section */

/* Resolve (dirfd,path) for a tracee to guest_abs + host path.
 * Returns class; host filled for PC_ROOTFS. PC_PASSTHROUGH also used
 * for unknown dirfd (kernel will do its best). */
static enum path_class resolve_for(struct tracee *t, int dirfd,
                                   const char *path, int nofollow,
                                   char *guest_abs, size_t gcap,
                                   char *host, size_t hcap) {
    if (dirfd == MAGIC_DIRFD) {
        /* exec handler's own host-path syscall: perform as-is */
        snprintf(host, hcap, "%s", path);
        snprintf(guest_abs, gcap, "%s", path);
        return PC_ROOTFS;
    }
    const char *base = t->cwd;
    if (path[0] != '/' && dirfd != AT_FDCWD) {
        const char *p = tracee_fd_path(t, dirfd);
        if (!p) return PC_PASSTHROUGH;
        base = p;
    }
    normalize_guest(base, path, guest_abs, gcap);
    enum path_class pc = classify(guest_abs);
    if (pc == PC_ROOTFS)
        resolve_guest_buf(guest_abs, nofollow, host, hcap);
    return pc;
}

static int memfd_with_content(const char *name, const void *data, size_t len) {
    int fd = memfd_create(name, MFD_CLOEXEC);
    if (fd < 0) return -errno;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, (const char *)data + off, len - off);
        if (n <= 0) { int e = errno; close(fd); return -e; }
        off += n;
    }
    lseek(fd, 0, SEEK_SET);
    return fd;
}

/* Hand guest a memfd copy of library files: linker mmaps PROT_EXEC,
 * anonymous inode passes W^X/SELinux far more readily than a file in
 * app-writable storage (proven on device in P1). */
static int maybe_memfd(int fd, const char *guest_path, int flags) {
    int is_lib = strstr(guest_path, ".so") ||
                 strstr(guest_path, "/linker64") ||
                 strstr(guest_path, "/linker");
    if (!is_lib || (flags & O_ACCMODE) != O_RDONLY) return fd;
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) return fd;
    int mfd = memfd_create("skernel-lib", MFD_CLOEXEC);
    if (mfd < 0) return fd;
    char buf[65536];
    ssize_t n;
    off_t off = 0;
    while ((n = pread(fd, buf, sizeof(buf), off)) > 0) {
        ssize_t w = 0;
        while (w < n) {
            ssize_t k = write(mfd, buf + w, n - w);
            if (k <= 0) { close(mfd); return fd; }
            w += k;
        }
        off += n;
    }
    lseek(mfd, 0, SEEK_SET);
    close(fd);
    return mfd;
}

/* Install fd into tracee via ADDFD+SEND (completes the syscall). */
static void addfd_respond(int nfd, struct seccomp_notif *req,
                          struct tracee *t, int fd, int flags,
                          const char *guest_abs) {
    struct seccomp_notif_addfd addfd;
    memset(&addfd, 0, sizeof(addfd));
    addfd.id = req->id;
    addfd.flags = SECCOMP_ADDFD_FLAG_SEND;
    addfd.srcfd = fd;
    addfd.newfd = 0;
    addfd.newfd_flags = (flags & O_CLOEXEC) ? O_CLOEXEC : 0;
    int r = ioctl(nfd, SECCOMP_IOCTL_NOTIF_ADDFD, &addfd);
    if (r < 0) {
        fprintf(g_log, "  ADDFD failed: %s\n", strerror(errno));
        respond(nfd, req, 0, -errno, 0);
    } else if (guest_abs) {
        tracee_record_fd(t, r, guest_abs);
    }
    close(fd);
}

static void handle_openat(int nfd, struct seccomp_notif *req,
                          struct tracee *t, int is_openat2) {
    int dirfd = (int)req->data.args[0];
    char path[PATH_MAX];
    if (child_read_str(req->pid, req->data.args[1], path, sizeof(path)) < 0) {
        respond(nfd, req, 0, -EFAULT, 0);
        return;
    }
    int flags;
    mode_t mode = 0;
    if (is_openat2) {
        struct { uint64_t flags, mode, resolve; } how;
        if (child_read(req->pid, req->data.args[2], &how, sizeof(how)) < 0) {
            respond(nfd, req, 0, -EFAULT, 0);
            return;
        }
        flags = (int)how.flags;
        mode = (mode_t)how.mode;
    } else {
        flags = (int)req->data.args[2];
        mode = (mode_t)req->data.args[3];
    }
    char guest_abs[PATH_MAX], host[PATH_MAX];
    enum path_class pc = resolve_for(t, dirfd, path, flags & O_NOFOLLOW,
                                     guest_abs, sizeof(guest_abs),
                                     host, sizeof(host));
    if (pc == PC_PASSTHROUGH) {
        fprintf(g_log, "  openat(%s) -> continue\n", path);
        respond_continue(nfd, req);
        return;
    }
    if (pc == PC_BLOCKED) {
        fprintf(g_log, "  openat(%s) -> blocked -ENOENT\n", guest_abs);
        respond(nfd, req, 0, -ENOENT, 0);
        return;
    }
    if (pc == PC_PROPS) {
        int fd = props_serve(guest_abs, flags);
        fprintf(g_log, "  openat(%s) -> props %s\n", guest_abs,
                fd >= 0 ? "ok" : strerror(-fd));
        if (fd < 0) respond(nfd, req, 0, fd, 0);
        else addfd_respond(nfd, req, t, fd, flags, guest_abs);
        return;
    }
    if (pc == PC_FAKE_FILE) {
        char buf[512];
        const char *content = fake_file_content(guest_abs, buf, sizeof(buf), t);
        size_t len = strlen(content);
        if (strstr(guest_abs, "cmdline") && strstr(guest_abs, "self"))
            len += 1; /* include NUL terminator */
        int fd = memfd_with_content("skernel-proc", content, len);
        fprintf(g_log, "  openat(%s) -> fake file\n", guest_abs);
        if (fd < 0) respond(nfd, req, 0, fd, 0);
        else addfd_respond(nfd, req, t, fd, flags, NULL);
        return;
    }
    /* PC_ROOTFS. Strip O_PATH: ADDFD of an O_PATH fd fails EBADF
     * (seen on device in P1 for openat(/system/lib64)); a real fd
     * serves fstatat/dirfd uses at least as well. */
    int open_flags = (flags & ~O_PATH) | O_CLOEXEC;
    int fd = open(host, open_flags, mode);
    int saved = errno;
    fprintf(g_log, "  openat(%s) -> %s : %s\n", guest_abs, host,
            fd < 0 ? strerror(saved) : "ok");
    if (fd < 0) {
        respond(nfd, req, 0, -saved, 0);
        return;
    }
    fd = maybe_memfd(fd, guest_abs, flags);
    addfd_respond(nfd, req, t, fd, flags,
                  dirfd == MAGIC_DIRFD ? NULL : guest_abs);
}

static void handle_path_op(int nfd, struct seccomp_notif *req,
                           struct tracee *t) {
    int nr = req->data.nr;
    int dirfd = (int)req->data.args[0];
    char path[PATH_MAX];
    if (child_read_str(req->pid, req->data.args[1], path, sizeof(path)) < 0) {
        respond(nfd, req, 0, -EFAULT, 0);
        return;
    }
    int nofollow = 0;
    if (nr == __NR_newfstatat) nofollow = req->data.args[3] & AT_SYMLINK_NOFOLLOW;
    if (nr == __NR_statx) nofollow = !(req->data.args[2] & AT_SYMLINK_FOLLOW);
    if (nr == __NR_readlinkat) nofollow = 1;
    char guest_abs[PATH_MAX], host[PATH_MAX];
    enum path_class pc = resolve_for(t, dirfd, path, nofollow,
                                     guest_abs, sizeof(guest_abs),
                                     host, sizeof(host));
    /* /proc/self/exe|cwd readlink lies */
    if (nr == __NR_readlinkat &&
        (!strcmp(guest_abs, "/proc/self/exe") ||
         !strcmp(guest_abs, "/proc/thread-self/exe") ||
         !strcmp(guest_abs, "/proc/self/cwd") ||
         !strcmp(guest_abs, "/proc/thread-self/cwd"))) {
        tracee_sync_shared(t);
        const char *target = strstr(guest_abs, "exe") ? t->exe : t->cwd;
        size_t cap = req->data.args[3];
        size_t n = strlen(target);
        if (n > cap) n = cap;
        fprintf(g_log, "  readlinkat(%s) -> %s\n", guest_abs, target);
        if (child_write(req->pid, req->data.args[2], target, n) < 0)
            respond(nfd, req, 0, -EFAULT, 0);
        else
            respond(nfd, req, n, 0, 0);
        return;
    }
    if (pc == PC_PASSTHROUGH || pc == PC_PROPS || pc == PC_FAKE_FILE) {
        if (pc == PC_PASSTHROUGH) { respond_continue(nfd, req); return; }
        /* stat/access on fake/props: pretend a regular file */
        if (nr == __NR_faccessat || nr == __NR_faccessat2) {
            respond(nfd, req, 0, 0, 0);
            return;
        }
        if (nr == __NR_newfstatat || nr == __NR_statx) {
            /* stat our own /dev/null as template, adjust mode */
            struct stat st;
            stat("/dev/null", &st);
            st.st_mode = S_IFREG | 0444;
            st.st_uid = 0; st.st_gid = 0;
            st.st_size = pc == PC_PROPS ? (off_t)g_props_area_size : 0;
            if (nr == __NR_newfstatat) {
                if (child_write(req->pid, req->data.args[2], &st, sizeof(st)) < 0)
                    respond(nfd, req, 0, -EFAULT, 0);
                else respond(nfd, req, 0, 0, 0);
            } else {
                struct statx stx;
                memset(&stx, 0, sizeof(stx));
                stx.stx_mask = STATX_BASIC_STATS;
                stx.stx_mode = S_IFREG | 0444;
                stx.stx_size = pc == PC_PROPS ? g_props_area_size : 0;
                stx.stx_nlink = 1;
                if (child_write(req->pid, req->data.args[4], &stx, sizeof(stx)) < 0)
                    respond(nfd, req, 0, -EFAULT, 0);
                else respond(nfd, req, 0, 0, 0);
            }
            return;
        }
        respond(nfd, req, 0, -EINVAL, 0);
        return;
    }
    if (pc == PC_BLOCKED) {
        respond(nfd, req, 0, -ENOENT, 0);
        return;
    }
    fprintf(g_log, "  %s(%s) -> %s\n", syscall_name(nr), guest_abs, host);
    int64_t val = 0;
    int32_t err = 0;
    if (nr == __NR_faccessat || nr == __NR_faccessat2) {
        if (access(host, (int)req->data.args[2]) < 0) err = -errno;
    } else if (nr == __NR_newfstatat) {
        struct stat st;
        int r = nofollow ? lstat(host, &st) : stat(host, &st);
        if (r < 0) err = -errno;
        else {
            st.st_uid = g_uid; st.st_gid = g_gid; /* ownership lie */
            if (child_write(req->pid, req->data.args[2], &st, sizeof(st)) < 0)
                err = -EFAULT;
        }
    } else if (nr == __NR_statx) {
        struct statx stx;
        int r = statx(AT_FDCWD, host, nofollow ? AT_SYMLINK_NOFOLLOW : 0,
                      (unsigned)req->data.args[3], &stx);
        if (r < 0) err = -errno;
        else {
            stx.stx_uid = g_uid; stx.stx_gid = g_gid;
            if (child_write(req->pid, req->data.args[4], &stx, sizeof(stx)) < 0)
                err = -EFAULT;
        }
    } else if (nr == __NR_readlinkat) {
        char target[PATH_MAX];
        ssize_t n = readlink(host, target, sizeof(target));
        if (n < 0) err = -errno;
        else {
            size_t cap = req->data.args[3];
            if ((size_t)n > cap) n = cap;
            if (child_write(req->pid, req->data.args[2], target, n) < 0)
                err = -EFAULT;
            else val = n;
        }
    } else if (nr == __NR_mkdirat) {
        if (mkdir(host, (mode_t)req->data.args[2]) < 0) err = -errno;
    } else if (nr == __NR_unlinkat) {
        int flags = (int)req->data.args[2];
        int r = (flags & AT_REMOVEDIR) ? rmdir(host) : unlink(host);
        if (r < 0) err = -errno;
    } else if (nr == __NR_fchmodat || nr == __NR_fchmodat2) {
        if (chmod(host, (mode_t)req->data.args[2]) < 0) err = -errno;
    } else if (nr == __NR_fchownat) {
        /* ownership is faked; pretend success if file exists */
        struct stat st;
        if (stat(host, &st) < 0) err = -errno;
    } else if (nr == __NR_utimensat) {
        struct timespec ts[2];
        const struct timespec *tsp = NULL;
        if (req->data.args[2]) {
            if (child_read(req->pid, req->data.args[2], ts, sizeof(ts)) < 0) {
                respond(nfd, req, 0, -EFAULT, 0);
                return;
            }
            tsp = ts;
        }
        if (utimensat(AT_FDCWD, host, tsp,
                      (int)req->data.args[3] & AT_SYMLINK_NOFOLLOW) < 0)
            err = -errno;
    }
    respond(nfd, req, val, err, 0);
}

static void handle_chdir(int nfd, struct seccomp_notif *req,
                         struct tracee *t) {
    int nr = req->data.nr;
    char guest_abs[PATH_MAX];
    if (nr == __NR_fchdir) {
        const char *p = tracee_fd_path(t, (int)req->data.args[0]);
        if (!p) { respond(nfd, req, 0, -EBADF, 0); return; }
        snprintf(guest_abs, sizeof(guest_abs), "%s", p);
    } else {
        char path[PATH_MAX];
        if (child_read_str(req->pid, req->data.args[0], path, sizeof(path)) < 0) {
            respond(nfd, req, 0, -EFAULT, 0);
            return;
        }
        normalize_guest(t->cwd, path, guest_abs, sizeof(guest_abs));
    }
    enum path_class pc = classify(guest_abs);
    if (pc == PC_ROOTFS) {
        char host[PATH_MAX];
        resolve_guest_buf(guest_abs, 0, host, sizeof(host));
        struct stat st;
        if (stat(host, &st) < 0) {
            respond(nfd, req, 0, -errno, 0);
            return;
        }
        if (!S_ISDIR(st.st_mode)) {
            respond(nfd, req, 0, -ENOTDIR, 0);
            return;
        }
    }
    snprintf(t->cwd, sizeof(t->cwd), "%s", guest_abs);
    tracee_push_cwd(t);
    fprintf(g_log, "  chdir -> %s\n", t->cwd);
    respond(nfd, req, 0, 0, 0);
}

static void handle_getcwd(int nfd, struct seccomp_notif *req,
                          struct tracee *t) {
    size_t cap = req->data.args[1];
    size_t n = strlen(t->cwd) + 1;
    if (cap < n) {
        respond(nfd, req, 0, -ERANGE, 0);
        return;
    }
    if (child_write(req->pid, req->data.args[0], t->cwd, n) < 0)
        respond(nfd, req, 0, -EFAULT, 0);
    else
        respond(nfd, req, n, 0, 0); /* kernel returns len incl NUL */
}

/* Identity lies. Returns 1 if handled. */
static int handle_identity(int nfd, struct seccomp_notif *req,
                           struct tracee *t) {
    int nr = req->data.nr;
    (void)t;
    switch (nr) {
    case __NR_getuid: case __NR_geteuid:
        respond(nfd, req, g_uid, 0, 0); return 1;
    case __NR_getgid: case __NR_getegid:
        respond(nfd, req, g_gid, 0, 0); return 1;
    case __NR_getgroups: {
        int size = (int)req->data.args[0];
        uint32_t groups[4] = { (uint32_t)g_gid, 1000, 1004, 1015 };
        int count = g_uid == 0 ? 1 : 4;
        if (size == 0) { respond(nfd, req, count, 0, 0); return 1; }
        if (size < count) { respond(nfd, req, 0, -EINVAL, 0); return 1; }
        if (child_write(req->pid, req->data.args[1], groups,
                        count * sizeof(uint32_t)) < 0)
            respond(nfd, req, 0, -EFAULT, 0);
        else
            respond(nfd, req, count, 0, 0);
        return 1;
    }
    case __NR_getresuid: case __NR_getresgid: {
        uint32_t v = nr == __NR_getresuid ? g_uid : g_gid;
        for (int i = 0; i < 3; i++)
            if (child_write(req->pid, req->data.args[i], &v, 4) < 0) {
                respond(nfd, req, 0, -EFAULT, 0);
                return 1;
            }
        respond(nfd, req, 0, 0, 0);
        return 1;
    }
    case __NR_setuid: case __NR_setgid: case __NR_setreuid:
    case __NR_setregid: case __NR_setresuid: case __NR_setresgid:
    case __NR_setgroups: case __NR_setfsuid: case __NR_setfsgid:
        /* Pretend success: guest init/zygote will ask; real uid
         * never changes. Identity answers above stay consistent. */
        respond(nfd, req, 0, 0, 0);
        return 1;
    case __NR_uname: {
        struct utsname un;
        memset(&un, 0, sizeof(un));
        strcpy(un.sysname, "Linux");
        strcpy(un.nodename, "dm1q");
        strcpy(un.release, "5.15.148-android13-8-00001");
        strcpy(un.version, "#1 SMP PREEMPT");
#if defined(__aarch64__)
        strcpy(un.machine, "aarch64");
#else
        strcpy(un.machine, "x86_64");
#endif
        if (child_write(req->pid, req->data.args[0], &un, sizeof(un)) < 0)
            respond(nfd, req, 0, -EFAULT, 0);
        else
            respond(nfd, req, 0, 0, 0);
        return 1;
    }
    case __NR_capget: {
        /* struct __user_cap_data_struct x2: full caps if uid 0 */
        uint32_t data[6];
        uint32_t full = g_uid == 0 ? 0xffffffffU : 0;
        data[0] = full; data[1] = full; data[2] = 0;
        data[3] = full; data[4] = full; data[5] = 0;
        if (req->data.args[1] &&
            child_write(req->pid, req->data.args[1], data, sizeof(data)) < 0)
            respond(nfd, req, 0, -EFAULT, 0);
        else
            respond(nfd, req, 0, 0, 0);
        return 1;
    }
    case __NR_capset:
        respond(nfd, req, 0, 0, 0);
        return 1;
    default:
        return 0;
    }
}

static void dump_proc_state(pid_t pid, const char *why) {
    fprintf(stderr, "skernel: watchdog: %s (guest pid %d)\n", why, pid);
    fprintf(g_log, "skernel: watchdog: %s (guest pid %d)\n", why, pid);
    const char *names[] = { "status", "wchan", "stack", "syscall" };
    for (size_t i = 0; i < sizeof(names)/sizeof(names[0]); i++) {
        char path[128], buf[2048];
        snprintf(path, sizeof(path), "/proc/%d/%s", pid, names[i]);
        int fd = open(path, O_RDONLY);
        if (fd < 0) continue;
        ssize_t n = read(fd, buf, sizeof(buf) - 1);
        close(fd);
        if (n <= 0) continue;
        buf[n] = 0;
        fprintf(stderr, "--- /proc/%d/%s ---\n%s\n", pid, names[i], buf);
        fprintf(g_log, "--- /proc/%d/%s ---\n%s\n", pid, names[i], buf);
    }
    fflush(g_log);
}

static int status_to_rc(int status, pid_t pid, int is_initial) {
    if (WIFEXITED(status)) {
        fprintf(stderr, "skernel: guest%s pid %d exited normally, code %d\n",
                is_initial ? "" : " child", pid, WEXITSTATUS(status));
        fprintf(g_log, "skernel: guest%s pid %d exited normally, code %d\n",
                is_initial ? "" : " child", pid, WEXITSTATUS(status));
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        fprintf(stderr, "skernel: guest%s pid %d killed by signal %d (%s)%s\n",
                is_initial ? "" : " child", pid, WTERMSIG(status),
                strsignal(WTERMSIG(status)),
                WCOREDUMP(status) ? " (core dumped)" : "");
        fprintf(g_log, "skernel: guest%s pid %d killed by signal %d (%s)%s\n",
                is_initial ? "" : " child", pid, WTERMSIG(status),
                strsignal(WTERMSIG(status)),
                WCOREDUMP(status) ? " (core dumped)" : "");
        return 128 + WTERMSIG(status);
    }
    return 1;
}

/* Multi-tracee supervisor: clone/fork children inherit the filter and
 * report to the same listener. We are a subreaper, so orphaned guest
 * descendants reparent here and get reaped. Exit when the initial
 * guest has exited AND no tracees remain (POLLHUP), or watchdog. */
static int supervise(int nfd, pid_t initial) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigchld;
    sigaction(SIGCHLD, &sa, NULL); /* no SA_RESTART: poll must wake */
    long notifies = 0;
    char last_syscall[128] = "(none yet)";
    int initial_rc = -1;
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        /* reap any descendant */
        for (;;) {
            int status;
            pid_t w = waitpid(-1, &status, WNOHANG);
            if (w <= 0) break;
            int rc = status_to_rc(status, w, w == initial);
            if (w == initial) initial_rc = rc;
        }
        if (g_timeout_sec > 0) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            if (now.tv_sec - start.tv_sec >= g_timeout_sec) {
                char why[256];
                snprintf(why, sizeof(why),
                         "no exit after %ds, %ld syscalls, last: %s",
                         g_timeout_sec, notifies, last_syscall);
                dump_proc_state(initial, why);
                for (struct tracee *t = g_tracees; t; t = t->next)
                    kill(t->pid, SIGKILL);
                kill(initial, SIGKILL);
                int status;
                while (waitpid(-1, &status, 0) > 0) {
                    if (initial_rc < 0)
                        initial_rc = status_to_rc(status, initial, 1);
                }
                fflush(g_log);
                return initial_rc >= 0 ? initial_rc : 124;
            }
        }
        struct pollfd pfd = { .fd = nfd, .events = POLLIN };
        int pr = poll(&pfd, 1, 200);
        if (pr < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "skernel: poll notify fd: %s\n", strerror(errno));
            kill(initial, SIGKILL);
            return 1;
        }
        if (pr == 0) {
            /* No notifications: if initial exited and nobody is left
             * to notify, POLLHUP would have fired; but if a guest
             * daemonized and sleeps, we stay until watchdog by
             * design. Only finish early if initial exited and all
             * known tracees are gone. */
            if (initial_rc >= 0) {
                int alive = 0;
                for (struct tracee *t = g_tracees; t; t = t->next)
                    if (t->pid != initial && kill(t->pid, 0) == 0) alive = 1;
                if (!alive) { fflush(g_log); return initial_rc; }
            }
            continue;
        }
        if (pfd.revents & (POLLHUP | POLLERR)) {
            /* All tracees gone. */
            int status;
            pid_t w;
            while ((w = waitpid(-1, &status, 0)) > 0) {
                int rc = status_to_rc(status, w, w == initial);
                if (w == initial) initial_rc = rc;
            }
            fflush(g_log);
            return initial_rc >= 0 ? initial_rc : 1;
        }
        if (!(pfd.revents & POLLIN)) continue;
        struct seccomp_notif req;
        memset(&req, 0, sizeof(req));
        if (ioctl(nfd, SECCOMP_IOCTL_NOTIF_RECV, &req) < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == ENOENT)
                continue;
            fprintf(stderr, "skernel: NOTIF_RECV: %s\n", strerror(errno));
            kill(initial, SIGKILL);
            return 1;
        }
        notifies++;
        int nr = req.data.nr;
        struct tracee *t = get_tracee(req.pid);
        snprintf(last_syscall, sizeof(last_syscall), "%s (nr %d, pid %d)",
                 syscall_name(nr), nr, req.pid);
        if (notifies <= 20 || notifies % 200 == 0)
            fprintf(stderr, "skernel: notify #%ld: [%d] %s\n",
                    notifies, req.pid, syscall_name(nr));
        fprintf(g_log, "[%d] %s(%#llx, %#llx, %#llx, %#llx, %#llx, %#llx)\n",
                req.pid, syscall_name(nr),
                (unsigned long long)req.data.args[0],
                (unsigned long long)req.data.args[1],
                (unsigned long long)req.data.args[2],
                (unsigned long long)req.data.args[3],
                (unsigned long long)req.data.args[4],
                (unsigned long long)req.data.args[5]);
        fflush(g_log);
#ifdef __NR_readlink
        if (nr == __NR_readlink) {
            /* old-style readlink(path,buf,cap): rewrite as readlinkat */
            struct seccomp_notif r2 = req;
            r2.data.nr = __NR_readlinkat;
            r2.data.args[3] = req.data.args[2];
            r2.data.args[2] = req.data.args[1];
            r2.data.args[1] = req.data.args[0];
            r2.data.args[0] = AT_FDCWD;
            handle_path_op(nfd, &r2, t);
        } else
#endif
#ifdef __NR_access
        if (nr == __NR_access) {
            struct seccomp_notif r2 = req;
            r2.data.nr = __NR_faccessat;
            r2.data.args[2] = req.data.args[1];
            r2.data.args[1] = req.data.args[0];
            r2.data.args[0] = AT_FDCWD;
            handle_path_op(nfd, &r2, t);
        } else
#endif
        if (nr == __NR_openat) handle_openat(nfd, &req, t, 0);
        else if (nr == __NR_openat2) handle_openat(nfd, &req, t, 1);
        else if (nr == __NR_faccessat || nr == __NR_faccessat2 ||
                 nr == __NR_newfstatat || nr == __NR_statx ||
                 nr == __NR_readlinkat || nr == __NR_mkdirat ||
                 nr == __NR_unlinkat || nr == __NR_fchmodat ||
                 nr == __NR_fchmodat2 || nr == __NR_fchownat ||
                 nr == __NR_utimensat)
            handle_path_op(nfd, &req, t);
        else if (nr == __NR_fstat) {
            /* Bionic checks uid/gid/mode on the prop-area fd itself */
            const char *fp = tracee_fd_path(t, (int)req.data.args[0]);
            if (fp && !strcmp(fp, "/dev/__properties__")) {
                struct stat st;
                stat("/dev/null", &st);
                st.st_mode = S_IFREG | 0444;
                st.st_uid = 0; st.st_gid = 0;
                st.st_size = g_props_area_size;
                st.st_nlink = 1;
                if (child_write(req.pid, req.data.args[1], &st,
                                sizeof(st)) < 0)
                    respond(nfd, &req, 0, -EFAULT, 0);
                else
                    respond(nfd, &req, 0, 0, 0);
            } else {
                respond_continue(nfd, &req);
            }
        }
        else if (nr == __NR_chdir || nr == __NR_fchdir)
            handle_chdir(nfd, &req, t);
        else if (nr == __NR_getcwd)
            handle_getcwd(nfd, &req, t);
        else if (nr == __NR_rt_sigaction &&
                 (int)req.data.args[0] == SIGSYS) {
            /* Guest must not replace our exec handler. Pretend the
             * install worked; report old handler as SIG_DFL. */
            fprintf(g_log, "  rt_sigaction(SIGSYS) -> faked success\n");
            respond(nfd, &req, 0, 0, 0);
        } else if (nr == __NR_clone || nr == __NR_clone3) {
            /* Children inherit filter+handler. CLONE_VM|VFORK exec
             * would corrupt the parent (shared memory); log it. */
            unsigned long flags = nr == __NR_clone
                ? req.data.args[0] : 0;
            if (flags & 0x4000 /*CLONE_VFORK*/)
                fprintf(g_log, "  WARNING: CLONE_VFORK guest; exec "
                        "in vfork child is unsafe in P2\n");
            respond_continue(nfd, &req);
        } else if (nr == __NR_sigaltstack) {
            /* Keep our exec-handler altstack; pretend guest's was set */
            if (req.data.args[1]) {
                struct { void *sp; int flags; size_t size; } old;
                memset(&old, 0, sizeof(old));
                old.flags = SS_DISABLE;
                child_write(req.pid, req.data.args[1], &old, sizeof(old));
            }
            respond(nfd, &req, 0, 0, 0);
        } else if (handle_identity(nfd, &req, t)) {
            /* handled */
        } else {
            /* Includes wait4, kill, getpid/getppid (real pids:
             * wait/kill semantics need them), mmap/mprotect, futex,
             * sockets, binder ioctls would land here if a binder fd
             * existed -- it cannot, /dev/binder is blocked. */
            respond_continue(nfd, &req);
        }
        fflush(g_log);
    }
}

/* ------------------------------------------------------------------ */
/* child: load guest, install handler+filter, jump                     */
/* ------------------------------------------------------------------ */
extern char **environ;

static int install_filter(int ctrl_sock) {
    /* Trap every syscall to the supervisor, except:
     * - execve/execveat -> RET_TRAP (SIGSYS handler re-enters loader)
     * - sendmsg/read on the control socket (child hands over the
     *   listener fd and waits for go; trapping those deadlocks) */
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, arch)),
#if defined(__aarch64__)
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
#elif defined(__x86_64__)
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
#endif
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execve, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execveat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_sendmsg, 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_read, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)ctrl_sock, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
    };
    struct sock_fprog prog = { .len = sizeof(filter) / sizeof(filter[0]),
                               .filter = filter };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) die("no_new_privs");
    int fd = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                     SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
    if (fd < 0) {
        fprintf(stderr, "skernel: seccomp(SECCOMP_SET_MODE_FILTER, "
                "NEW_LISTENER) failed: %s -- kernel may lack "
                "CONFIG_SECCOMP_FILTER/user notification, or SELinux "
                "denied it (check logcat avc)\n", strerror(errno));
        _exit(127);
    }
    return fd;
}

static void child_run(int sock, const char *guest_prog, char **guest_argv,
                      int guest_argc) {
    /* exec handler first: it must exist before any guest code runs */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigsys_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    /* Handler needs real stack (PATH_MAX buffers, loader): give it a
     * dedicated altstack so small guest thread stacks cannot overflow.
     * Guest sigaltstack() calls are faked by the supervisor so this
     * stays ours across exec. */
    void *alt = mmap(NULL, 256 * 1024, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (alt == MAP_FAILED) die("mmap sigaltstack");
    stack_t ss = { .ss_sp = alt, .ss_size = 256 * 1024, .ss_flags = 0 };
    if (sigaltstack(&ss, NULL) < 0) die("sigaltstack");
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSYS, &sa, NULL) < 0) die("sigaction SIGSYS");

    char guest_abs[PATH_MAX];
    normalize_guest("/", guest_prog, guest_abs, sizeof(guest_abs));
    char host_prog[PATH_MAX];
    if (resolve_guest_buf(guest_abs, 0, host_prog, sizeof(host_prog)) < 0)
        die("resolve guest prog");
    /* Pre-jump, our own syscalls are untrapped; but read_file_raw
     * uses MAGIC_DIRFD which only the supervisor understands. Use
     * plain open via a temporary: temporarily treat magic as AT_FDCWD
     * by opening with open() in load path -- instead, load through
     * a wrapper: set a flag so RS openat uses AT_FDCWD. Simpler:
     * chdir-independent absolute host paths work with AT_FDCWD too,
     * but MAGIC_DIRFD is invalid pre-filter. So do the initial load
     * with g_pre_filter set and read_file_raw checking it. */
    g_pre_filter = 1;
    struct loaded prog, interp;
    int r = load_elf_raw(host_prog, &prog);
    if (r < 0) { errno = -r; die("load guest prog"); }
    interp = prog;
    if (prog.interp[0]) {
        char host_interp[PATH_MAX];
        resolve_guest_buf(prog.interp, 0, host_interp, sizeof(host_interp));
        r = load_elf_raw(host_interp, &interp);
        if (r < 0) { errno = -r; die("load interp"); }
    }
    /* environment: inherit host, add guest basics */
    int envc = 0;
    while (environ[envc]) envc++;
    char **envp = malloc(sizeof(char *) * (envc + 8));
    int n = 0;
    for (int i = 0; i < envc; i++) {
        /* drop host Android vars that would confuse guest */
        if (!strncmp(environ[i], "ANDROID_ROOT=", 13) ||
            !strncmp(environ[i], "ANDROID_DATA=", 13) ||
            !strncmp(environ[i], "BOOTCLASSPATH=", 14) ||
            !strncmp(environ[i], "PATH=", 5))
            continue;
        envp[n++] = environ[i];
    }
    envp[n++] = "ANDROID_ROOT=/system";
    envp[n++] = "ANDROID_DATA=/data";
    envp[n++] = "PATH=/system/bin:/system/xbin";
    envp[n++] = "HOME=/data/local/tmp";
    envp[n++] = "TMPDIR=/data/local/tmp";
    envp[n++] = "SHELL=/system/bin/sh";
    envp[n] = NULL;
    int serr = 0;
    uintptr_t sp = build_stack(&prog, &interp, guest_abs, guest_argv,
                               guest_argc, envp, n, &serr);
    if (!sp) { errno = -serr; die("build stack"); }
    g_pre_filter = 0;
    fprintf(stderr,
            "skernel: child %d loaded prog base=%#lx entry=%#lx phdr=%#lx "
            "interp base=%#lx entry=%#lx sp=%#lx\n",
            getpid(), (unsigned long)prog.base, (unsigned long)prog.entry,
            (unsigned long)prog.phdr, (unsigned long)interp.base,
            (unsigned long)interp.entry, (unsigned long)sp);
    if (g_no_seccomp) {
        fprintf(stderr, "skernel: --no-seccomp: jumping to guest directly "
                "(execve will fail ENOSYS under qemu)\n");
        close(sock);
        jump_to(interp.entry, sp);
    }
    /* NOTE: no stdio between install_filter and send_fd. */
    fprintf(stderr, "skernel: installing seccomp filter, then jumping\n");
    int nfd = install_filter(sock);
    if (send_fd(sock, nfd) < 0) die("send notify fd");
    char go;
    if (read(sock, &go, 1) != 1) die("wait go");
    close(sock);
    close(nfd);
    jump_to(interp.entry, sp);
}

/* --- guest properties -------------------------------------------------
 * Bionic decides single-area vs serialized-contexts mode by stat'ing
 * /dev/__properties__: regular file -> pre-split single prop_area
 * (open, fstat, mmap PROT_READ MAP_SHARED). It rejects the area
 * unless st_uid==st_gid==0 and mode is not group/other-writable --
 * checked on the opened fd, so the supervisor fakes fstat for the
 * prop-area fd too (real memfd has app uid/gid on device).
 * Format (clean-room, validated against guest getprop in VM):
 * header 128B {bytes_used, serial, magic 0x504f5250, version
 * 0xfc6ed0ab, reserved[28]}; offsets relative to data start (128);
 * trie nodes split on '.', children BST ordered by (namelen, strcmp)
 * -- length first; prop_info {serial, value[92], name[]}, short
 * serial=len<<24, long (>=92) serial=1<<16 with offset at value[56].
 * One shared memfd for the session; every open ADDFDs a dup of it so
 * MAP_SHARED serial/futex state stays coherent across guest procs. */
struct prop_entry { char *name; char *value; };
static struct prop_entry *g_props;
static int g_nprops, g_props_cap;
static int g_props_memfd = -1;
/* g_props_area_size declared above */

static const char *prop_get(const char *name) {
    for (int i = 0; i < g_nprops; i++)
        if (!strcmp(g_props[i].name, name)) return g_props[i].value;
    return NULL;
}
static void prop_set(const char *name, const char *value, int force) {
    for (int i = 0; i < g_nprops; i++) {
        if (!strcmp(g_props[i].name, name)) {
            if (force || strncmp(name, "ro.", 3) != 0) {
                free(g_props[i].value);
                g_props[i].value = strdup(value);
            }
            return; /* ro.* first wins */
        }
    }
    if (g_nprops == g_props_cap) {
        g_props_cap = g_props_cap ? g_props_cap * 2 : 256;
        g_props = realloc(g_props, g_props_cap * sizeof(*g_props));
    }
    g_props[g_nprops].name = strdup(name);
    g_props[g_nprops].value = strdup(value);
    g_nprops++;
}
static void props_load_file(const char *guest_path) {
    char host[PATH_MAX];
    if (resolve_guest_buf(guest_path, 0, host, sizeof(host)) < 0) return;
    FILE *f = fopen(host, "r");
    if (!f) return;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        if (line[0] == '#' || line[0] == 0) continue;
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = 0;
        prop_set(line, eq + 1, 0);
    }
    fclose(f);
}

/* trie node (in-memory, serialized with offsets) */
struct trie {
    char *comp;
    int prop; /* index into g_props or -1 */
    struct trie *left, *right, *children;
    uint32_t offset;
};
static int trie_cmp(const char *a, const char *b) {
    size_t la = strlen(a), lb = strlen(b);
    if (la != lb) return la < lb ? -1 : 1; /* length FIRST */
    return strcmp(a, b);
}
static struct trie *trie_new(const char *comp) {
    struct trie *t = calloc(1, sizeof(*t));
    t->comp = strdup(comp);
    t->prop = -1;
    return t;
}
static struct trie *trie_insert_child(struct trie *parent, const char *comp) {
    if (!parent->children) {
        parent->children = trie_new(comp);
        return parent->children;
    }
    struct trie *cur = parent->children;
    for (;;) {
        int c = trie_cmp(comp, cur->comp);
        if (c == 0) return cur;
        struct trie **next = c < 0 ? &cur->left : &cur->right;
        if (!*next) { *next = trie_new(comp); return *next; }
        cur = *next;
    }
}

struct area_buf { unsigned char *data; size_t len, cap; };
static uint32_t area_alloc(struct area_buf *b, size_t size) {
    size_t aligned = (b->len + 3) & ~3UL;
    if (aligned + size > b->cap) {
        b->cap = (aligned + size) * 2 + 4096;
        b->data = realloc(b->data, b->cap);
    }
    memset(b->data + b->len, 0, aligned + size - b->len);
    b->len = aligned + size;
    return aligned; /* offset relative to data start */
}
static void area_u32(struct area_buf *b, uint32_t off, uint32_t v) {
    memcpy(b->data + off, &v, 4);
}
static void trie_serialize(struct area_buf *b, struct trie *t) {
    size_t namelen = strlen(t->comp);
    t->offset = area_alloc(b, 20 + namelen + 1);
    area_u32(b, t->offset + 0, namelen);
    memcpy(b->data + t->offset + 20, t->comp, namelen + 1);
    if (t->left) {
        trie_serialize(b, t->left);
        area_u32(b, t->offset + 8, t->left->offset);
    }
    if (t->right) {
        trie_serialize(b, t->right);
        area_u32(b, t->offset + 12, t->right->offset);
    }
    if (t->children) {
        trie_serialize(b, t->children);
        area_u32(b, t->offset + 16, t->children->offset);
    }
    if (t->prop >= 0) {
        struct prop_entry *p = &g_props[t->prop];
        size_t vlen = strlen(p->value), nlen = strlen(p->name);
        uint32_t poff = area_alloc(b, 4 + 92 + nlen + 1);
        if (vlen < 92) {
            area_u32(b, poff, (uint32_t)vlen << 24);
            memcpy(b->data + poff + 4, p->value, vlen + 1);
        } else {
            area_u32(b, poff, 1U << 16); /* kLongFlag */
            const char *msg =
                "Must use __system_property_read_callback() to read";
            memcpy(b->data + poff + 4, msg, strlen(msg) + 1);
            uint32_t loff = area_alloc(b, vlen + 1);
            memcpy(b->data + loff, p->value, vlen + 1);
            /* offset from prop_info start, stored at value[56] */
            area_u32(b, poff + 4 + 56, (128 + loff) - (128 + poff));
        }
        memcpy(b->data + poff + 4 + 92, p->name, nlen + 1);
        area_u32(b, t->offset + 4, poff);
    }
}

static void props_init(void) {
    /* init-ish load order; ro.* first wins, others last wins */
    props_load_file("/system/build.prop");
    props_load_file("/system_ext/etc/build.prop");
    props_load_file("/product/etc/build.prop");
    props_load_file("/vendor/build.prop");
    props_load_file("/odm/etc/build.prop");
    /* synthesize canonical ro.product.* like init, source order
     * odm,vendor,product,system_ext,system */
    const char *srcs[] = { "odm", "vendor", "product", "system_ext",
                           "system" };
    const char *fields[] = { "brand", "device", "manufacturer",
                             "model", "name" };
    for (size_t fi = 0; fi < sizeof(fields)/sizeof(fields[0]); fi++) {
        char canon[128];
        snprintf(canon, sizeof(canon), "ro.product.%s", fields[fi]);
        if (prop_get(canon)) continue;
        for (size_t si = 0; si < sizeof(srcs)/sizeof(srcs[0]); si++) {
            char key[128];
            snprintf(key, sizeof(key), "ro.product.%s.%s", srcs[si],
                     fields[fi]);
            const char *v = prop_get(key);
            if (v && *v) { prop_set(canon, v, 1); break; }
        }
    }
    if (!prop_get("ro.build.fingerprint")) {
        const char *v = prop_get("ro.system.build.fingerprint");
        if (!v) v = prop_get("ro.vendor.build.fingerprint");
        if (v) prop_set("ro.build.fingerprint", v, 1);
    }
    if (!prop_get("ro.property_service.version"))
        prop_set("ro.property_service.version", "2", 1);
    if (g_nprops == 0) {
        fprintf(stderr, "skernel: no guest properties found in rootfs\n");
        return;
    }
    struct trie *root = trie_new("");
    for (int i = 0; i < g_nprops; i++) {
        char name[256];
        snprintf(name, sizeof(name), "%s", g_props[i].name);
        struct trie *cur = root;
        char *save = NULL;
        for (char *comp = strtok_r(name, ".", &save); comp;
             comp = strtok_r(NULL, ".", &save))
            cur = trie_insert_child(cur, comp);
        cur->prop = i;
    }
    struct area_buf b = { NULL, 0, 0 };
    trie_serialize(&b, root);
    size_t total = 128 + b.len;
    unsigned char *area = calloc(1, total);
    uint32_t hdr[4] = { (uint32_t)total, 0, 0x504f5250U, 0xfc6ed0abU };
    memcpy(area, hdr, sizeof(hdr));
    memcpy(area + 128, b.data, b.len);
    g_props_memfd = memfd_create("skernel-props", MFD_CLOEXEC);
    if (g_props_memfd < 0) { perror("skernel: memfd props"); return; }
    size_t off = 0;
    while (off < total) {
        ssize_t n = write(g_props_memfd, area + off, total - off);
        if (n <= 0) { perror("skernel: write props"); return; }
        off += n;
    }
    g_props_area_size = total;
    fprintf(stderr, "skernel: guest properties: %d props, area %zu bytes\n",
            g_nprops, total);
    free(area);
    free(b.data);
}

static int props_serve(const char *guest_abs, int flags) {
    (void)flags;
    if (strcmp(guest_abs, "/dev/__properties__") != 0)
        return -ENOENT; /* property_info/context files: never host's */
    if (g_props_memfd < 0) return -ENOENT;
    /* Reopen via /proc/self/fd for an independent file offset
     * (dup would share the supervisor's offset, left at EOF). */
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", g_props_memfd);
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0) fd = dup(g_props_memfd);
    if (fd >= 0) lseek(fd, 0, SEEK_SET);
    return fd < 0 ? -errno : fd;
}

int main(int argc, char **argv) {
    g_log = stderr;
    setvbuf(stderr, NULL, _IOLBF, 0);
    g_hwcap = getauxval(AT_HWCAP);
    g_hwcap2 = getauxval(AT_HWCAP2);
    g_sysinfo_ehdr = getauxval(AT_SYSINFO_EHDR);
    int i = 1;
    while (i < argc) {
        if (i + 1 < argc && !strcmp(argv[i], "--log")) {
            g_log = fopen(argv[i + 1], "w");
            if (!g_log) die("open log");
            setvbuf(g_log, NULL, _IOLBF, 0);
            i += 2;
        } else if (i + 1 < argc && !strcmp(argv[i], "--timeout")) {
            g_timeout_sec = atoi(argv[i + 1]);
            i += 2;
        } else if (i + 1 < argc && !strcmp(argv[i], "--uid")) {
            g_uid = atoi(argv[i + 1]);
            i += 2;
        } else if (i + 1 < argc && !strcmp(argv[i], "--gid")) {
            g_gid = atoi(argv[i + 1]);
            i += 2;
        } else if (!strcmp(argv[i], "--no-seccomp")) {
            g_no_seccomp = 1;
            i += 1;
        } else break;
    }
    if (argc - i < 2) {
        fprintf(stderr,
                "usage: skernel [--log FILE] [--timeout SEC] [--uid N] "
                "[--gid N] [--no-seccomp] ROOTFS GUEST_PROG [ARGS...]\n");
        return 2;
    }
    /* rootfs as absolute host path so handler/supervisor agree
     * regardless of cwd changes */
    char *rp = realpath(argv[i], NULL);
    snprintf(g_rootfs, sizeof(g_rootfs), "%s", rp ? rp : argv[i]);
    free(rp);
    const char *guest_prog = argv[i + 1];
    char **guest_argv = &argv[i + 1];
    int guest_argc = argc - (i + 1);
    normalize_guest("/", guest_prog, g_initial_exe, sizeof(g_initial_exe));

    /* shared page: mapped before fork; each guest process has its
     * own COW copy at the same VA, supervisor reads/writes it via
     * process_vm_readv/writev. */
    g_shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_shared == MAP_FAILED) die("mmap shared page");
    memset(g_shared, 0, 4096);
    g_shared->magic = SHARED_MAGIC;
    xstrcpy(g_shared->exe, g_initial_exe, sizeof(g_shared->exe));
    snprintf(g_shared->cwd, sizeof(g_shared->cwd), "/");

    props_init();

    int socks[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, socks) < 0) die("socketpair");
    /* Orphaned guest descendants reparent to supervisor for reaping */
    prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
    pid_t child = fork();
    if (child < 0) die("fork");
    if (child == 0) {
        close(socks[0]);
        child_run(socks[1], guest_prog, guest_argv, guest_argc);
        _exit(127);
    }
    close(socks[1]);
    fprintf(stderr, "skernel: supervisor pid %d, guest child pid %d, "
            "timeout %ds, fake uid/gid %d/%d\n",
            getpid(), child, g_timeout_sec, g_uid, g_gid);
    if (g_no_seccomp) {
        close(socks[0]);
        struct timespec start;
        clock_gettime(CLOCK_MONOTONIC, &start);
        for (;;) {
            int status;
            pid_t w = waitpid(child, &status, WNOHANG);
            if (w == child) return status_to_rc(status, child, 1);
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            if (g_timeout_sec > 0 &&
                now.tv_sec - start.tv_sec >= g_timeout_sec) {
                dump_proc_state(child, "no-seccomp watchdog");
                kill(child, SIGKILL);
                waitpid(child, &status, 0);
                return status_to_rc(status, child, 1);
            }
            struct timespec ts = { 0, 100 * 1000 * 1000 };
            nanosleep(&ts, NULL);
        }
    }
    int nfd = recv_fd(socks[0]);
    if (nfd < 0) {
        fprintf(stderr, "skernel: child failed before seccomp setup\n");
        int status;
        waitpid(child, &status, 0);
        return 1;
    }
    fprintf(stderr, "skernel: listener fd received (%d), sending go\n", nfd);
    if (write(socks[0], "G", 1) != 1) die("go signal");
    close(socks[0]);
    int rc = supervise(nfd, child);
    fprintf(g_log, "skernel: guest exited with %d\n", rc);
    return rc;
}
