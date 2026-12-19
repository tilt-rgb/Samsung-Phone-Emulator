/* skernel P3 prototype: ELF loader + seccomp-notify supervisor with
 * execve re-entry, identity lies, path translation and a userspace
 * binder shim (fake /dev/binder, transaction routing between guest
 * processes, supervisor service registry; see docs/P3_DESIGN.md).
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
#include <dirent.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

/* musl < 1.2.5 headers lack statx; define the kernel struct + wrapper.
 * Needed for the musl build: glibc static-pie startup calls
 * set_robust_list/rseq, which Android's untrusted_app seccomp filter
 * traps with SIGSYS before main (P4a exit=159). musl startup only
 * calls set_tid_address. */
#ifndef __NR_fchmodat2
#define __NR_fchmodat2 452
#endif
#ifndef STATX_BASIC_STATS
#define STATX_BASIC_STATS 0x000007ffU
struct statx_timestamp { int64_t tv_sec; uint32_t tv_nsec; int32_t __reserved; };
struct statx {
    uint32_t stx_mask; uint32_t stx_blksize; uint64_t stx_attributes;
    uint32_t stx_nlink; uint32_t stx_uid; uint32_t stx_gid;
    uint16_t stx_mode; uint16_t __spare0[1]; uint64_t stx_ino;
    uint64_t stx_size; uint64_t stx_blocks; uint64_t stx_attributes_mask;
    struct statx_timestamp stx_atime, stx_btime, stx_ctime, stx_mtime;
    uint32_t stx_rdev_major, stx_rdev_minor, stx_dev_major, stx_dev_minor;
    uint64_t stx_mnt_id; uint32_t stx_dio_mem_align, stx_dio_offset_align;
    uint64_t __spare3[12];
};
static int statx(int dirfd, const char *path, int flags, unsigned mask,
                 struct statx *buf) {
    return (int)syscall(__NR_statx, dirfd, path, flags, mask, buf);
}
#endif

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
    uint64_t stack_top;  /* fake guest stack VMA end (handler updates) */
    uint64_t stack_base; /* fake guest stack VMA start */
    char exe[256];  /* current guest exe path (handler updates) */
    char cwd[256];  /* current guest cwd (supervisor updates) */
};

static char g_rootfs[PATH_MAX];
static FILE *g_log;
static int g_timeout_sec = 30; /* watchdog; 0 disables */
static int g_no_seccomp = 0;
static int g_uid = 0, g_gid = 0; /* fake guest identity */
static const char *g_frame_file; /* P4b: host frame sink (RGBA file) */
static int g_linger_sec = 5; /* kill leftover tracees this long after
                                initial guest exits; 0 = wait forever */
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
    uintptr_t map_lo, map_hi; /* mapped VA range of this image */
    int phnum;
    char interp[PATH_MAX];
};

/* VA ranges of the currently running guest prog/interp images in
 * this process (fork copies them; exec updates them). An ET_EXEC
 * guest must load at its fixed VA: if that collides with the
 * previous guest image (exec of the same static binary, or a static
 * prog exec'ing another static prog at 0x400000), the old image is
 * unmapped and the load retried -- real execve replaces the whole
 * address space, so this is the correct semantics. It must NOT
 * collide with skernel's own image: the aarch64 build is therefore
 * -static-pie (kernel loads it at a randomized high VA, leaving
 * 0x400000 free); a plain -static ET_EXEC skernel sits at 0x400000
 * itself and every static guest exec fails EEXIST (P3 on-device
 * bug, binder_test exit 126 "File exists"). */
static uintptr_t g_prev_lo[2], g_prev_hi[2]; /* [0]=prog [1]=interp */
static void record_prev_images(const struct loaded *prog,
                               const struct loaded *interp) {
    g_prev_lo[0] = prog->map_lo; g_prev_hi[0] = prog->map_hi;
    if (interp != prog) {
        g_prev_lo[1] = interp->map_lo; g_prev_hi[1] = interp->map_hi;
    } else {
        g_prev_lo[1] = g_prev_hi[1] = 0;
    }
}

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
    if (fixed && mem == -EEXIST) {
        /* Collision with the previous guest image? Unmap it (execve
         * replaces the address space) and retry once. Collision with
         * anything else (skernel itself if built non-PIE, arena,
         * altstack) stays EEXIST -- we cannot relocate ET_EXEC. */
        int unmapped = 0;
        for (int i = 0; i < 2; i++) {
            if (g_prev_hi[i] > g_prev_lo[i] && lo < g_prev_hi[i] &&
                g_prev_lo[i] < lo + span) {
                RS(__NR_munmap, (long)g_prev_lo[i],
                   (long)(g_prev_hi[i] - g_prev_lo[i]));
                g_prev_lo[i] = g_prev_hi[i] = 0;
                unmapped = 1;
            }
        }
        if (unmapped)
            mem = RS(__NR_mmap, (long)lo, (long)span,
                     PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                     -1, 0);
    }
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
    out->map_lo = (uintptr_t)mem;
    out->map_hi = (uintptr_t)mem + span;
    out->entry = bias + eh->e_entry;
    /* PT_PHDR if present, else first PT_LOAD vaddr + e_phoff
     * (ET_EXEC static binaries: lo is 0x400000, not 0) */
    out->phdr = bias + lo + eh->e_phoff;
    for (int i = 0; i < eh->e_phnum; i++)
        if (ph[i].p_type == PT_PHDR)
            out->phdr = bias + ph[i].p_vaddr;
    out->phnum = eh->e_phnum;
    RS(__NR_munmap, (long)img, (long)len);
    return 0;
}

/* Load PT_INTERP, with fallback: early-boot daemons (servicemanager,
 * hwservicemanager, init) name /system/bin/bootstrap/linker64, which
 * a trimmed rootfs may not carry. The bootstrap and APEX linkers are
 * the same bionic linker built for pre-APEX boot; if the named interp
 * is missing but /system/bin/linker64 exists, use it and say so.
 * Raw-syscall only (SIGSYS handler safe). */
static int load_interp(const char *guest_interp, struct loaded *out) {
    char host_interp[PATH_MAX];
    int r = resolve_guest_buf(guest_interp, 0, host_interp,
                              sizeof(host_interp));
    if (r < 0) return r;
    r = load_elf_raw(host_interp, out);
    if (r != -ENOENT || !xstrcmp(guest_interp, "/system/bin/linker64"))
        return r;
    char host_fb[PATH_MAX];
    if (resolve_guest_buf("/system/bin/linker64", 0, host_fb,
                          sizeof(host_fb)) < 0)
        return r;
    int r2 = load_elf_raw(host_fb, out);
    if (r2 < 0) return r;
    static const char pre[] = "skernel: interp ";
    static const char post[] =
        " missing in rootfs, falling back to /system/bin/linker64\n";
    RS(__NR_write, 2, (long)pre, (long)(sizeof(pre) - 1));
    RS(__NR_write, 2, (long)guest_interp, (long)xstrlen(guest_interp));
    RS(__NR_write, 2, (long)post, (long)(sizeof(post) - 1));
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
    /* P7 fix4/fix5: guest bionic pthread_getattr_np(main) does
     * NOT look at the current SP. It reads startstack (field 28)
     * from /proc/self/stat, finds the /proc/self/maps VMA
     * containing startstack, and reports stack_base = VMA end -
     * RLIMIT_STACK (8MB in untrusted_app), stack_size =
     * RLIMIT_STACK. ART InitStackHwm then sets stack_begin =
     * stack_base + guard_size + 4096 (main guard_size=0) and
     * ProtectStack mprotects PROT_NONE at stack_begin-4096, i.e.
     * exactly stack_base, exit(1)ing on failure.
     * Fix4 mapped a 64KB guard below an RLIMIT-sized fake stack,
     * but the device still failed identically: /proc/self/stat
     * still reported the HOST kernel main-stack startstack, so
     * bionic found the host [stack] VMA (current extent far
     * smaller than RLIMIT_STACK) and stack_base landed ~8MB
     * below it, unmapped -> ENOMEM. Fix5 records the fake stack
     * VMA in the shared page and the supervisor rewrites
     * startstack in fake /proc/self/stat to the fake VMA end, so
     * bionic finds the fake stack VMA and stack_base lands at
     * guard offset inside it. Keep the guard margin and size
     * the usable part from RLIMIT_STACK (clamped) so the base
     * math lands inside the mapping for any host rlimit. */
    size_t stack_size = 8 * 1024 * 1024;
    {
        struct { uint64_t cur, max; } rl;
        if (RS(__NR_getrlimit, 3 /*RLIMIT_STACK*/, (long)&rl) == 0 &&
            rl.cur != UINT64_MAX && rl.cur > stack_size) {
            if (rl.cur > 64 * 1024 * 1024) {
                /* Cap so bionic's base math matches the mapping. */
                rl.cur = 64 * 1024 * 1024;
                RS(__NR_setrlimit, 3 /*RLIMIT_STACK*/, (long)&rl);
            }
            stack_size = (size_t)((rl.cur + 4095) & ~4095ULL);
        }
    }
    size_t guard = 64 * 1024;
    long mem = RS(__NR_mmap, 0, (long)(stack_size + guard),
                  PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (mem < 0 && mem > -4096) { *err = (int)mem; return 0; }
    char *sp = (char *)mem + guard + stack_size;
    if (g_shared && g_shared->magic == SHARED_MAGIC) {
        g_shared->stack_base = (uint64_t)(uintptr_t)mem;
        g_shared->stack_top = (uint64_t)(uintptr_t)sp;
    }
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
/* fix62: enumerate THIS (guest) process's fds. The old code opened
 * "/proc/self/fd" with MAGIC_DIRFD, which the supervisor performs
 * as-is in ITS OWN process and ADDFDs the directory fd into the
 * guest -- so getdents listed the SUPERVISOR's fds, not the guest's,
 * and close_inherited_fds never closed the sh script fd10 (fix61
 * log: still Not allowlisted (10): /system/bin/p7-test, guest path
 * via the fix60 readlink fallback). Open /proc/<guest-pid>/fd
 * instead: supervisor opens that directory and ADDFDs it; getdents
 * on it lists the guest's fds. getpid is not intercepted (real pid).
 * Manual path build: handler runs with guest TLS, no snprintf. */
static long open_guest_fd_dir(void) {
    char path[32] = "/proc/";
    long pid = RS(__NR_getpid, 0);
    char digits[12]; int nd = 0;
    if (pid <= 0) return -1;
    while (pid > 0) { digits[nd++] = (char)('0' + pid % 10); pid /= 10; }
    int k = 6;
    while (nd > 0) path[k++] = digits[--nd];
    path[k++] = '/'; path[k++] = 'f'; path[k++] = 'd'; path[k] = 0;
    return RS(__NR_openat, MAGIC_DIRFD, (long)path,
              O_RDONLY | O_DIRECTORY | O_CLOEXEC);
}
static void close_cloexec_fds(void) {
    long dfd = open_guest_fd_dir();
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

/* fix61: app_process must not inherit shell fds. Guest mksh keeps
 * its script on fd10 and redirections >=10 are reserved in mksh
 * (exec 10<&- is a fatal special-builtin error, exit127 -- proven
 * in guest sh under qemu, fix60 regression), so p7-test cannot
 * close it. Close every fd >2 except init sockets 190/191 when
 * exec'ing app_process64; zygote fd allowlist then sees only
 * stdio + init sockets (+ whatever app_process opens itself). */
static void close_inherited_fds(void) {
    long dfd = open_guest_fd_dir();
    if (dfd >= 0) {
        char buf[8192];
        for (;;) {
            long n = RS(__NR_getdents64, dfd, (long)buf, sizeof(buf));
            if (n <= 0) break;
            long off = 0;
            while (off < n) {
                unsigned short reclen;
                memcpy(&reclen, buf + off + 16, 2);
                const char *name = buf + off + 19;
                if (name[0] >= '0' && name[0] <= '9') {
                    int fd = 0;
                    for (const char *s = name; *s >= '0' && *s <= '9'; s++)
                        fd = fd * 10 + (*s - '0');
                    if (fd != dfd && fd > 2 && fd != 190 && fd != 191)
                        RS(__NR_close, fd);
                }
                off += reclen;
            }
        }
        RS(__NR_close, dfd);
        return;
    }
    for (int fd = 3; fd < 1024; fd++)
        if (fd != 190 && fd != 191) RS(__NR_close, fd);
}
static int ends_with(const char *s, const char *suffix) {
    size_t ls = xstrlen(s), lf = xstrlen(suffix);
    return ls >= lf && memcmp(s + ls - lf, suffix, lf) == 0;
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
    /* Copy argv/envp strings out of the old image first: loading an
     * ET_EXEC prog may unmap the previous image (see load_elf_raw),
     * and argv strings can live in its .rodata. */
    {
        size_t total = 0;
        for (int i = 0; i < argc; i++) total += xstrlen(argv[i]) + 1;
        for (int i = 0; i < envc; i++) total += xstrlen(envp[i]) + 1;
        size_t ptrs = (size_t)(argc + envc + 2) * sizeof(char *);
        long buf = RS(__NR_mmap, 0, (long)(ptrs + total + 4096),
                      PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (buf < 0 && buf > -4096) return (int)buf;
        char **na = (char **)buf;
        char **ne = na + argc + 1;
        char *s = (char *)buf + ptrs;
        for (int i = 0; i < argc; i++) {
            size_t l = xstrlen(argv[i]) + 1;
            memcpy(s, argv[i], l); na[i] = s; s += l;
        }
        na[argc] = NULL;
        for (int i = 0; i < envc; i++) {
            size_t l = xstrlen(envp[i]) + 1;
            memcpy(s, envp[i], l); ne[i] = s; s += l;
        }
        ne[envc] = NULL;
        argv = na;
        envp = ne;
    }
    struct loaded prog, interp;
    r = load_elf_raw(host, &prog);
    if (r < 0) return r;
    interp = prog;
    if (prog.interp[0]) {
        r = load_interp(prog.interp, &interp);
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
    record_prev_images(&prog, prog.interp[0] ? &interp : &prog);
    close_cloexec_fds();
    if (ends_with(guest_abs, "/app_process64")) close_inherited_fds();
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

/* Per-tracee state: guest cwd/exe and fd->guest-path for dirfd ops.
 * req.pid from seccomp-notify is a TID; tgid is the process. */
/* fix88: 64 records overflowed during zygote preload (68+
 * bootclasspath jars + libs, closes leave tombstones). fix87
 * evicted tombstones when full, but tombstones are load-bearing:
 * forkSystemServer's FileDescriptorInfo scan fstats stale fdsan
 * fds and only the tombstone record makes that answer instead
 * of EBADF -> "Unable to stat" abort in the zygote parent
 * (fix87 device log: abort in nativeForkSystemServer, zygote-ss
 * exit 134, never entered system_server). Capacity up, record
 * paths shrunk (guest paths are short), tombstones never
 * evicted. */
#define MAX_TRACEE_FDS 320
#define FD_PATH_MAX 384
enum fd_kind { FDK_NORMAL, FDK_BINDER, FDK_SELINUX_ACCESS,
               FDK_SELINUX_CONTEXT, FDK_TOMBSTONE };
struct tracee {
    pid_t pid;  /* tid */
    pid_t tgid;
    uint64_t stack_top; /* fake guest stack VMA end, from shared page */
    char cwd[PATH_MAX];
    char exe[PATH_MAX];
    struct { int fd; int kind; int domain; int nonblock;
             char path[FD_PATH_MAX];
             /* fix87: original guest path, kept across tombstone
              * (path becomes /dev/null) so a pread on a dead
              * AssetManager fd can be served from the rootfs file.
              * fix88: only stored for .apk paths. */
             char orig[FD_PATH_MAX];
             char selinux_resp[256]; } fds[MAX_TRACEE_FDS];
    int nfds;
    struct tracee *next;
};
static struct tracee *g_tracees;
static char g_initial_exe[PATH_MAX] = "/system/bin/sh";

static pid_t proc_tgid(pid_t tid) {
    char path[64], buf[2048];
    snprintf(path, sizeof(path), "/proc/%d/status", tid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        /* Android hidepid/SELinux could block this; then threads
         * look like processes and binder fd lookup breaks. Log it
         * loudly (once per tid) instead of failing silently. */
        fprintf(stderr, "skernel: proc_tgid(%d): open %s: %s\n",
                tid, path, strerror(errno));
        if (g_log) fprintf(g_log, "  proc_tgid(%d): %s\n", tid,
                           strerror(errno));
        return tid;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return tid;
    buf[n] = 0;
    char *p = strstr(buf, "\nTgid:");
    if (!p) return tid;
    return (pid_t)atoi(p + 6);
}
static pid_t proc_ppid(pid_t pid) {
    char path[64], buf[1024];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    char *rp = strrchr(buf, ')');
    if (!rp) return 0;
    char state;
    int ppid = 0;
    if (sscanf(rp + 2, "%c %d", &state, &ppid) != 2) return 0;
    return ppid;
}

static struct tracee *get_tracee(pid_t pid) {
    for (struct tracee *t = g_tracees; t; t = t->next)
        if (t->pid == pid) return t;
    struct tracee *t = calloc(1, sizeof(*t));
    t->pid = pid;
    t->tgid = proc_tgid(pid);
    strcpy(t->cwd, "/");
    strcpy(t->exe, g_initial_exe);
    /* Inherit fd map from parent process (fork inherits binder fd
     * and friends; the endpoint is shared, like the real kernel's
     * binder_proc behind an inherited fd). ONLY for a new process
     * (tid == tgid): a new THREAD shares its process fd table and
     * sibling search finds the records; inheriting the ppid
     * process map into a thread tracee shadows the real records
     * (stale fd N kind NORMAL from the parent process wins over
     * the binder record) -> ioctl CONTINUE -> ENOTTY on the
     * eventfd. That was the on-device ctx threadpool failure and
     * likely the servicemanager threadpool spin. */
    pid_t ppid = proc_ppid(t->tgid);
    if (pid == t->tgid && ppid > 0 && ppid != t->tgid) {
        for (struct tracee *p = g_tracees; p; p = p->next) {
            if (p->tgid == ppid && p->nfds > 0) {
                memcpy(t->fds, p->fds, sizeof(t->fds));
                t->nfds = p->nfds;
                snprintf(t->cwd, sizeof(t->cwd), "%s", p->cwd);
                break;
            }
        }
    }
    /* Inherit cwd/exe from the tracee's shared page (fork copies it,
     * exec handler updates exe, supervisor updates cwd on chdir). */
    if (g_shared) {
        struct shared_page sp;
        if (child_read(pid, (uintptr_t)g_shared, &sp, sizeof(sp)) ==
                (ssize_t)sizeof(sp) && sp.magic == SHARED_MAGIC) {
            if (sp.cwd[0]) snprintf(t->cwd, sizeof(t->cwd), "%s", sp.cwd);
            if (sp.exe[0]) snprintf(t->exe, sizeof(t->exe), "%s", sp.exe);
            t->stack_top = sp.stack_top;
        }
    }
    t->next = g_tracees;
    g_tracees = t;
    return t;
}
static void tracee_forget_fd(struct tracee *t, int fd);
static void tracee_record_fd_kind(struct tracee *t, int fd,
                                  const char *guest, int kind, int domain) {
    /* fix57: threads share the fd table but records are per-tid;
     * a stale sibling record for the same fd number (closed and
     * reused) must not shadow the new one in fd_path searches. */
    tracee_forget_fd(t, fd);
    if (t->nfds >= MAX_TRACEE_FDS && kind != FDK_NORMAL) {
        /* fix88: NEVER evict a tombstone (fix87 regression: the
         * forkSystemServer fd scan needs tombstone records to
         * answer fstat/readlink for stale fdsan fds). A binder/
         * selinux record must never be dropped either (dropped
         * binder record -> ioctl CONTINUE -> ENOTTY on the
         * eventfd, "Inappropriate ioctl for device"), so make
         * room by evicting a plain NORMAL record instead. */
        for (int i = 0; i < t->nfds; i++)
            if (t->fds[i].kind == FDK_NORMAL) {
                t->fds[i] = t->fds[--t->nfds];
                break;
            }
    }
    if (t->nfds < MAX_TRACEE_FDS) {
        t->fds[t->nfds].fd = fd;
        t->fds[t->nfds].kind = kind;
        t->fds[t->nfds].domain = domain;
        t->fds[t->nfds].nonblock = 0;
        t->fds[t->nfds].selinux_resp[0] = 0;
        snprintf(t->fds[t->nfds].path, FD_PATH_MAX, "%s", guest);
        /* orig only matters for the framework-res pread path */
        size_t gl = strlen(guest);
        if (gl >= 4 && !strcmp(guest + gl - 4, ".apk"))
            snprintf(t->fds[t->nfds].orig, FD_PATH_MAX, "%s", guest);
        else
            t->fds[t->nfds].orig[0] = 0;
        t->nfds++;
    } else {
        static int warned;
        if (!warned) {
            warned = 1;
            fprintf(stderr, "skernel: fd record table full fix88 "
                    "pid=%d fd=%d kind=%d path=%s dropped\n",
                    t->tgid, fd, kind, guest);
        }
    }
}
static const char *tracee_fd_path(struct tracee *t, int fd) {
    /* threads share the fd table: search siblings, like fd_kind */
    for (struct tracee *s = g_tracees; s; s = s->next) {
        if (s->tgid != t->tgid) continue;
        for (int i = 0; i < s->nfds; i++)
            if (s->fds[i].fd == fd) return s->fds[i].path;
    }
    return NULL;
}
/* fix88: original guest path even after tombstone. */
static const char *tracee_fd_orig(struct tracee *t, int fd) {
    for (struct tracee *s = g_tracees; s; s = s->next) {
        if (s->tgid != t->tgid) continue;
        for (int i = 0; i < s->nfds; i++)
            if (s->fds[i].fd == fd && s->fds[i].orig[0])
                return s->fds[i].orig;
    }
    return NULL;
}
/* How many fd records of kind/domain remain for this tgid (used to
 * avoid declaring a binder endpoint dead when one dup is closed
 * while another is still open). */
static int tracee_count_fds(struct tracee *t, int kind, int domain) {
    int n = 0;
    for (struct tracee *s = g_tracees; s; s = s->next) {
        if (s->tgid != t->tgid) continue;
        for (int i = 0; i < s->nfds; i++)
            if (s->fds[i].kind == kind && s->fds[i].domain == domain)
                n++;
    }
    return n;
}
/* fd record for (tgid, fd): threads share the process fd table, but
 * tracees are per-tid, so search siblings too. */
static int tracee_fd_kind(struct tracee *t, int fd, int *domain) {
    /* Prefer a special kind over NORMAL if stale duplicate records
     * exist (defense in depth against fd-map inheritance bugs). */
    int found = FDK_NORMAL, found_domain = 0, have = 0;
    for (struct tracee *s = g_tracees; s; s = s->next) {
        if (s->tgid != t->tgid) continue;
        for (int i = 0; i < s->nfds; i++)
            if (s->fds[i].fd == fd) {
                if (!have || s->fds[i].kind != FDK_NORMAL) {
                    found = s->fds[i].kind;
                    found_domain = s->fds[i].domain;
                    have = 1;
                }
                if (found != FDK_NORMAL) {
                    if (domain) *domain = found_domain;
                    return found;
                }
            }
    }
    if (domain) *domain = found_domain;
    return found;
}
/* O_NONBLOCK is per file description, not per process: a looper
 * thread opening /dev/binder O_NONBLOCK must not make the main
 * thread's blocking WRITE_READ return EAGAIN (binder_test
 * affinity probe caught exactly that). */
static int tracee_fd_nonblock(struct tracee *t, int fd) {
    for (struct tracee *s = g_tracees; s; s = s->next) {
        if (s->tgid != t->tgid) continue;
        for (int i = 0; i < s->nfds; i++)
            if (s->fds[i].fd == fd && s->fds[i].kind == FDK_BINDER)
                return s->fds[i].nonblock;
    }
    return 0;
}
static void tracee_set_fd_nonblock(struct tracee *t, int fd, int nb) {
    for (struct tracee *s = g_tracees; s; s = s->next) {
        if (s->tgid != t->tgid) continue;
        for (int i = 0; i < s->nfds; i++)
            if (s->fds[i].fd == fd) s->fds[i].nonblock = nb;
    }
}
static void tracee_forget_fd(struct tracee *t, int fd) {
    for (struct tracee *s = g_tracees; s; s = s->next) {
        if (s->tgid != t->tgid) continue;
        for (int i = 0; i < s->nfds; i++)
            if (s->fds[i].fd == fd) {
                s->fds[i] = s->fds[--s->nfds];
                i--;
            }
    }
}
/* fix59: a closed NORMAL fd leaves a tombstone record naming
 * /dev/null. Guest fdsan still lists the fd in fds_to_ignore at
 * nativeForkSystemServer (fd4 = libartpalette-system.so memfd,
 * opened by the linker and closed, fdsan entry stale), and
 * FileDescriptorInfo fstats it then allowlist-checks the
 * readlink path: no record -> "Unable to stat 4" (fix58),
 * stale real path -> "Not allowlisted" (fix56). /dev/null is
 * in the guest allowlist (libandroid_runtime strings) and the
 * fstat fake below answers char-device for it. The real fd
 * stays closed; a later open reusing the number overwrites the
 * record via record_fd_kind. Only fstat/readlink consult the
 * tombstone; read/write/ioctl continue to the real EBADF. */
static void tracee_tombstone_fd(struct tracee *t, int fd) {
    int found = 0;
    for (struct tracee *s = g_tracees; s; s = s->next) {
        if (s->tgid != t->tgid) continue;
        for (int i = 0; i < s->nfds; i++)
            if (s->fds[i].fd == fd && s->fds[i].kind == FDK_NORMAL) {
                if (fd == 10)
                    fprintf(g_log, "  close fd10 fix62 pid=%d "
                            "record=%s -> tombstone /dev/null\n",
                            t->tgid, s->fds[i].path);
                s->fds[i].kind = FDK_TOMBSTONE;
                snprintf(s->fds[i].path, FD_PATH_MAX, "/dev/null");
                found = 1;
            }
    }
    if (!found) tracee_forget_fd(t, fd);
}
static void tracee_tombstone_fd_range(struct tracee *t, unsigned first,
                                      unsigned last) {
    for (struct tracee *s = g_tracees; s; s = s->next) {
        if (s->tgid != t->tgid) continue;
        for (int i = 0; i < s->nfds; i++)
            if ((unsigned)s->fds[i].fd >= first &&
                (unsigned)s->fds[i].fd <= last &&
                s->fds[i].kind == FDK_NORMAL) {
                s->fds[i].kind = FDK_TOMBSTONE;
                snprintf(s->fds[i].path, FD_PATH_MAX, "/dev/null");
            }
    }
}
/* fix57: close_range(first,last) forgets every record in range. */
static void tracee_forget_fd_range(struct tracee *t, unsigned first,
                                   unsigned last) {
    for (struct tracee *s = g_tracees; s; s = s->next) {
        if (s->tgid != t->tgid) continue;
        for (int i = 0; i < s->nfds; i++)
            if ((unsigned)s->fds[i].fd >= first &&
                (unsigned)s->fds[i].fd <= last) {
                s->fds[i] = s->fds[--s->nfds];
                i--;
            }
    }
}
static void tracee_sync_shared(struct tracee *t) {
    if (!g_shared) return;
    struct shared_page sp;
    if (child_read(t->pid, (uintptr_t)g_shared, &sp, sizeof(sp)) ==
            (ssize_t)sizeof(sp) && sp.magic == SHARED_MAGIC) {
        if (sp.exe[0]) snprintf(t->exe, sizeof(t->exe), "%s", sp.exe);
        if (sp.stack_top) t->stack_top = sp.stack_top;
    }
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
                  PC_FAKE_FILE, PC_BINDER };
static const char *fake_file_content(const char *guest, char *buf, size_t cap,
                                     struct tracee *t, size_t *len_out);
static int binder_domain_of(const char *guest) {
    if (!strcmp(guest, "/dev/binder")) return 0;
    if (!strcmp(guest, "/dev/hwbinder")) return 1;
    if (!strcmp(guest, "/dev/vndbinder")) return 2;
    return -1;
}
static enum path_class classify(const char *guest) {
    if (!strncmp(guest, "/dev/__properties__", 19) &&
        (guest[19] == 0 || guest[19] == '/'))
        return PC_PROPS;
    if (binder_domain_of(guest) >= 0)
        return PC_BINDER; /* P3 userspace binder shim */
    if (!strcmp(guest, "/dev/kvm") || !strcmp(guest, "/dev/ashmem") ||
        !strncmp(guest, "/dev/binderfs", 13))
        return PC_BLOCKED; /* kvm/ashmem never in sandbox */
    char buf[4096];
    if (fake_file_content(guest, buf, sizeof(buf), NULL, NULL))
        return PC_FAKE_FILE;
    if (!strncmp(guest, "/proc/", 6) || !strcmp(guest, "/proc") ||
        !strncmp(guest, "/sys/", 5) || !strcmp(guest, "/sys") ||
        !strncmp(guest, "/dev/", 5) || !strcmp(guest, "/dev"))
        return PC_PASSTHROUGH;
    return PC_ROOTFS;
}

/* Fake SELinux context: guest daemons must not see the host shell
 * context (u:r:shell:s0 leak found in P2). su = permissive-ish root
 * domain every guest process claims for now; per-service domains
 * are a later consistency project. */
#define FAKE_SELINUX_CONTEXT "u:r:su:s0"
/* Per-exe SELinux domain lie: daemons check their own context
 * (servicemanager getcon -> mThisProcessContext, used as caller
 * context for its self addService("manager") and in access
 * checks) and peers receive it as binder secctx. Claiming su
 * for everything is both unrealistic and a plausible cause of
 * service-visibility filtering. Map well-known guest daemons to
 * their real AOSP domains; default su. */
static const char *selinux_context_for_exe(const char *exe) {
    const char *base = exe ? strrchr(exe, '/') : NULL;
    base = base ? base + 1 : (exe ? exe : "");
    static const struct { const char *exe, *ctx; } map[] = {
        { "servicemanager", "u:r:servicemanager:s0" },
        { "hwservicemanager", "u:r:hwservicemanager:s0" },
        { "vndservicemanager", "u:r:vndservicemanager:s0" },
        { "surfaceflinger", "u:r:surfaceflinger:s0" },
        { "init", "u:r:init:s0" },
        { "ueventd", "u:r:ueventd:s0" },
        { "logd", "u:r:logd:s0" },
        { "adbd", "u:r:adbd:s0" },
        { "app_process64", "u:r:zygote:s0" },
        { "app_process32", "u:r:zygote:s0" },
        { "installd", "u:r:installd:s0" },
        { "vold", "u:r:vold:s0" },
        { "netd", "u:r:netd:s0" },
        { "keystore2", "u:r:keystore:s0" },
        { "audioserver", "u:r:audioserver:s0" },
        { "cameraserver", "u:r:cameraserver:s0" },
        { "mediaserver", "u:r:mediaserver:s0" },
        { "drmserver", "u:r:drmserver:s0" },
        { "tombstoned", "u:r:tombstoned:s0" },
        { "healthd", "u:r:healthd:s0" },
        { "lmkd", "u:r:lmkd:s0" },
        { "statsd", "u:r:statsd:s0" },
        { "incidentd", "u:r:incidentd:s0" },
        { "gatekeeperd", "u:r:gatekeeperd:s0" },
        { "credstore", "u:r:credstore:s0" },
        { "apexd", "u:r:apexd:s0" },
        { "odrefresh", "u:r:odrefresh:s0" },
        { "wificond", "u:r:wificond:s0" },
        { "sh", "u:r:su:s0" },
        { "toybox", "u:r:su:s0" },
        { "service", "u:r:su:s0" },
    };
    for (size_t i = 0; i < sizeof(map)/sizeof(map[0]); i++)
        if (!strcmp(base, map[i].exe)) return map[i].ctx;
    return FAKE_SELINUX_CONTEXT;
}
static void tracee_sync_shared(struct tracee *t);
static const char *selinux_context_for_tgid(pid_t tgid) {
    for (struct tracee *t = g_tracees; t; t = t->next)
        if (t->tgid == tgid) {
            tracee_sync_shared(t);
            return selinux_context_for_exe(t->exe);
        }
    return FAKE_SELINUX_CONTEXT;
}
static int is_attr_current(const char *guest) {
    /* /proc/{self,thread-self,<pid>}/attr/{current,exec,fscreate,
     * keycreate,sockcreate,prev} */
    if (strncmp(guest, "/proc/", 6)) return 0;
    const char *p = guest + 6;
    if (!strncmp(p, "self/", 5)) p += 5;
    else if (!strncmp(p, "thread-self/", 12)) p += 12;
    else {
        if (!(*p >= '0' && *p <= '9')) return 0;
        while (*p >= '0' && *p <= '9') p++;
        if (*p != '/') return 0;
        p++;
    }
    return !strncmp(p, "attr/", 5);
}

static const char *fake_file_content(const char *guest, char *buf, size_t cap,
                                     struct tracee *t, size_t *len_out) {
    if (len_out) *len_out = 0;
    if (!strncmp(guest, "/dev/cpuset/", 12) ||
        !strncmp(guest, "/dev/cpuctl/", 12) ||
        !strncmp(guest, "/dev/stune/", 11) ||
        !strncmp(guest, "/dev/blkio/", 11) ||
        !strncmp(guest, "/dev/memcg/", 11) ||
        !strncmp(guest, "/dev/freezer/", 13)) {
        /* fix67 defense: guest cgroup controller files (tasks/
         * procs/cgroup.procs writes from libprocessgroup task
         * profiles). classify() passes /dev/ paths to the host, so
         * set_sched_policy(0,-1) wrote the host cpuset tasks
         * file as untrusted_app -> EPERM, fatal at
         * Zygote.cpp:768. Preload interposes set/get_sched_
         * policy + set/get_cpuset_policy; direct writers get
         * an empty writable memfd here. /dev/cgroup_info is
         * deliberately NOT faked: cpusets_enabled() must stay
         * false so set_cpuset_policy stays skipped. */
        buf[0] = 0;
        if (len_out) *len_out = 0;
        return buf;
    }
    if (is_attr_current(guest)) {
        /* /proc/<pid>/attr/current answers that process's domain;
         * self/thread-self answers the caller's. */
        const char *ctx = t ? selinux_context_for_exe(t->exe)
                            : FAKE_SELINUX_CONTEXT;
        if (guest[6] >= '0' && guest[6] <= '9')
            ctx = selinux_context_for_tgid(atoi(guest + 6));
        else if (t)
            tracee_sync_shared(t), ctx = selinux_context_for_exe(t->exe);
        snprintf(buf, cap, "%s", ctx);
        if (len_out) *len_out = strlen(buf);
        return buf;
    }
    if (!strcmp(guest, "/sys/fs/selinux/enforce")) {
        snprintf(buf, cap, "1\n");
        if (len_out) *len_out = strlen(buf);
        return buf;
    }
    if (!strcmp(guest, "/sys/fs/selinux/status")) {
        /* struct selinux_kernel_status: version, sequence,
         * enforcing, policyload, deny_unknown (all u32).
         * NB: sequence MUST be even. Odd means "kernel is updating
         * the status" and libselinux selinux_status_updated()
         * spins in sched_yield until it turns even -- with 1 here
         * the real servicemanager main thread burned 10000
         * sched_yield/window and never claimed context manager. */
        uint32_t st[5] = { 1, 2, 1, 1, 0 };
        size_t n = sizeof(st) < cap ? sizeof(st) : cap;
        memcpy(buf, st, n);
        if (len_out) *len_out = n;
        return buf;
    }
    if (!strncmp(guest, "/sys/fs/selinux/class/", 22)) {
        /* libselinux class/perm discovery before writing to access:
         * .../class/<class>/index and .../class/<class>/perms/<perm> */
        snprintf(buf, cap, "1\n");
        if (len_out) *len_out = strlen(buf);
        return buf;
    }
    if (!strcmp(guest, "/sys/fs/selinux/policyvers") ||
        !strcmp(guest, "/sys/fs/selinux/mls") ||
        !strcmp(guest, "/sys/fs/selinux/deny_unknown") ||
        !strcmp(guest, "/sys/fs/selinux/reject_unknown") ||
        !strcmp(guest, "/sys/fs/selinux/checkreqprot")) {
        snprintf(buf, cap, "%s\n",
                 strstr(guest, "policyvers") ? "33" :
                 strstr(guest, "mls") ? "1" : "0");
        if (len_out) *len_out = strlen(buf);
        return buf;
    }
    if (!strcmp(guest, "/sys/fs/selinux/access") ||
        !strcmp(guest, "/sys/fs/selinux/context") ||
        !strcmp(guest, "/sys/fs/selinux/create") ||
        !strcmp(guest, "/sys/fs/selinux/relabel") ||
        !strcmp(guest, "/sys/fs/selinux/user")) {
        /* write-then-read query files: served as special fds in
         * handle_openat; content here only marks the class. */
        buf[0] = 0;
        return buf;
    }
    if (!strcmp(guest, "/proc/self/stat") ||
        !strcmp(guest, "/proc/thread-self/stat")) {
        /* P7 fix5: bionic pthread_getattr_np(main) reads
         * startstack (field 28) here, then finds the maps VMA
         * containing it. The real file reports the host kernel
         * main stack, not the supervisor's fake guest stack, so
         * ART ProtectStack mprotected ~RLIMIT_STACK below the
         * host [stack] VMA and died ENOMEM. Serve the real stat
         * with comm = guest exe basename and startstack = fake
         * stack VMA end (shared page, updated by build_stack on
         * every guest exec). */
        if (!t) { /* classify() probe */
            snprintf(buf, cap, "0\n");
            if (len_out) *len_out = strlen(buf);
            return buf;
        }
        tracee_sync_shared(t);
        char path[64], raw[4096];
        snprintf(path, sizeof(path), "/proc/%d/stat", t->tgid);
        int fd = open(path, O_RDONLY);
        ssize_t n = fd >= 0 ? read(fd, raw, sizeof(raw) - 1) : -1;
        if (fd >= 0) close(fd);
        if (n <= 0) {
            fprintf(stderr, "skernel: fake stat: read %s failed\n", path);
            snprintf(buf, cap, "%d (guest) R 0 0 0 0 0 0 0 0 0 0 0 0 0 0 "
                     "0 0 1 0 0 0 0 0 0 0 0 %llu 0 0 0 0 0 0 0 0 0 0 0 "
                     "0 0 0 0 0 0 0 0 0 0 0 0 0\n", t->tgid,
                     (unsigned long long)t->stack_top);
            if (len_out) *len_out = strlen(buf);
            return buf;
        }
        raw[n] = 0;
        char *rp = strrchr(raw, ')');
        if (!rp || !t->stack_top) {
            fprintf(stderr, "skernel: fake stat: rp=%p stack_top=%#llx\n",
                    (void *)rp, (unsigned long long)t->stack_top);
            snprintf(buf, cap, "%s", raw);
            if (len_out) *len_out = strlen(buf);
            return buf;
        }
        /* Tokens after ')': field 3 (state) is token 1, so
         * startstack (field 28) is token 26. */
        char *p = rp + 1, *tok_start = NULL, *tok_end = NULL;
        for (int tok = 1; tok <= 26 && *p; tok++) {
            while (*p == ' ') p++;
            tok_start = p;
            while (*p && *p != ' ' && *p != '\n') p++;
            tok_end = p;
        }
        const char *base = strrchr(t->exe, '/');
        base = base ? base + 1 : t->exe;
        char comm[16];
        snprintf(comm, sizeof(comm), "%.15s", base);
        int w = snprintf(buf, cap, "%d (%s)%.*s%llu%s", t->tgid, comm,
                         (int)(tok_start - (rp + 1)), rp + 1,
                         (unsigned long long)t->stack_top, tok_end);
        if (w < 0 || (size_t)w >= cap) {
            fprintf(stderr, "skernel: fake stat: truncated w=%d cap=%zu\n",
                    w, cap);
            snprintf(buf, cap, "%s", raw);
        } else {
            fprintf(stderr, "skernel: fake stat tgid=%d startstack=%#llx\n",
                    t->tgid, (unsigned long long)t->stack_top);
        }
        if (len_out) *len_out = strlen(buf);
        return buf;
    }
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
        if (!p) {
            /* unknown dirfd: kernel resolves; keep guest_abs sane
             * for callers that inspect it (was uninitialized) */
            snprintf(guest_abs, gcap, "%s", path);
            return PC_PASSTHROUGH;
        }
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

/* Install fd into tracee via ADDFD (no SEND: syscall not completed
 * yet). Returns guest fd number or -errno. newfd=0: lowest free. */
static int install_fd_into(int nfd, struct seccomp_notif *req, int srcfd,
                           int newfd, int cloexec) {
    struct seccomp_notif_addfd addfd;
    memset(&addfd, 0, sizeof(addfd));
    addfd.id = req->id;
    /* fix57: specifying newfd requires SECCOMP_ADDFD_FLAG_SETFD,
     * else dup3 to a chosen fd fails (host test dup3(1,42)=-1). */
    addfd.flags = newfd ? 1 /* SECCOMP_ADDFD_FLAG_SETFD */ : 0;
    addfd.srcfd = srcfd;
    addfd.newfd = newfd;
    addfd.newfd_flags = cloexec ? O_CLOEXEC : 0;
    int r = ioctl(nfd, SECCOMP_IOCTL_NOTIF_ADDFD, &addfd);
    if (r < 0) return -errno;
    return r;
}

/* Install fd into tracee via ADDFD+SEND (completes the syscall). */
static void addfd_respond_kind(int nfd, struct seccomp_notif *req,
                               struct tracee *t, int fd, int flags,
                               const char *guest_abs, int kind, int domain) {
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
        tracee_record_fd_kind(t, r, guest_abs, kind, domain);
        tracee_set_fd_nonblock(t, r, !!(flags & O_NONBLOCK));
    }
    close(fd);
}
static void addfd_respond(int nfd, struct seccomp_notif *req,
                          struct tracee *t, int fd, int flags,
                          const char *guest_abs) {
    addfd_respond_kind(nfd, req, t, fd, flags, guest_abs, FDK_NORMAL, 0);
}

/* ------------------------------------------------------------------ */
/* P3: userspace binder shim                                           */
/*                                                                     */
/* /dev/binder|hwbinder|vndbinder opens return an eventfd the        */
/* supervisor signals when work is queued for that endpoint, so      */
/* poll/epoll on the binder fd block when idle and wake on a         */
/* transaction (a memfd here made servicemanager's Looper spin:      */
/* epoll always ready, 100k sched_yield on device). libbinder's      */
/* mmap of the fd is intercepted and answered with a per-domain VA   */
/* slot beside the parcel arena (contents are never dereferenced;    */
/* parcels arrive as arena pointers).                                */
/* ioctl(BINDER_WRITE_READ) is intercepted: BC_* commands are parsed  */
/* by the supervisor, transactions are routed between guest           */
/* processes as opaque parcels (bytes + offsets), flat_binder_object  */
/* entries are translated node<->handle, fd objects are moved with    */
/* pidfd_getfd + seccomp ADDFD into the receiver. A guest thread      */
/* blocked waiting for work simply has its seccomp notification       */
/* deferred -- the supervisor keeps serving other tracees and         */
/* answers the ioctl when a transaction/reply/death event arrives.    */
/* Handle 0: a guest process may claim context manager with           */
/* BINDER_SET_CONTEXT_MGR (real servicemanager/hwservicemanager);     */
/* until then the supervisor itself answers android.os.               */
/* IServiceManager (add/get/check/list) for the binder domain.        */
/* Parcel data is delivered into a per-process arena pre-mapped at a  */
/* fixed VA before fork (COW), so BR_TRANSACTION buffer pointers are  */
/* valid guest addresses; BC_FREE_BUFFER releases arena slots.        */
/* ------------------------------------------------------------------ */

#define BINDER_ARENA_BASE 0x6000000000ULL
#define BINDER_ARENA_SIZE (4 * 1024 * 1024)
/* Fake binder mmap slots, one per domain, right after the arena in
 * the same pre-fork mapping. fix79: slot was 1MB, but system_server
 * asks libbinder for a 2M transaction buffer ("system_server uses
 * 2M binder buffer" then mmap ~2M-8K) and got -EINVAL over-slot,
 * aborting in ProcessState ("unable to mmap transaction memory",
 * fix72 log). 4MB covers 2M with headroom; total pre-fork mapping
 * is arena 4MB + 3*4MB = 16MB VA, COW, untouched pages cost 0. */
#define BINDER_MMAP_SIZE (4 * 1024 * 1024)
#define BINDER_MAP_TOTAL (BINDER_ARENA_SIZE + 3 * BINDER_MMAP_SIZE)
static uintptr_t g_binder_arena = 0; /* VA in every guest process */

#define IOC(dir, type, nr, size) \
    (((unsigned)(dir) << 30) | ((unsigned)(size) << 16) | \
     ((unsigned)(type) << 8) | (unsigned)(nr))
#define IOC_NONE 0
#define IOC_WRITE 1
#define IOC_READ 2

struct binder_write_read {
    int64_t write_size;
    int64_t write_consumed;
    uint64_t write_buffer;
    int64_t read_size;
    int64_t read_consumed;
    uint64_t read_buffer;
};
struct binder_txn_data {
    union { uint32_t handle; uint64_t ptr; } target;
    uint64_t cookie;
    uint32_t code;
    uint32_t flags;
    int32_t sender_pid;
    uint32_t sender_euid;
    uint64_t data_size;
    uint64_t offsets_size;
    union {
        struct { uint64_t buffer; uint64_t offsets; } ptr;
        uint8_t buf[16];
    } data;
};
struct binder_ptr_cookie { uint64_t ptr; uint64_t cookie; };
/* Packed in UAPI: sizeof == 12, cookie at offset 4. Using
 * binder_ptr_cookie (16) here made BC_REQUEST_DEATH_NOTIFICATION
 * 0x4010630e instead of libbinder's 0x400c630e; servicemanager's
 * addService flush [BC_ACQUIRE BC_INCREFS BC_REQUEST_DEATH] (32B)
 * stopped at 16 consumed and libbinder aborted (P3 device). */
struct binder_handle_cookie { uint32_t handle; uint64_t cookie; }
    __attribute__((packed));
struct binder_pri_desc { int32_t priority; uint32_t desc; };
struct flat_binder_object {
    uint32_t type;
    uint32_t flags;
    union { uint64_t binder; uint32_t handle; } u;
    uint64_t cookie;
};
struct binder_fd_object {
    uint32_t type;
    uint32_t pad_flags;
    uint32_t fd;
    uint32_t pad;
    uint64_t cookie;
};
/* Kernel UAPI binder_buffer_object (HIDL Parcel writeBuffer /
 * writeEmbeddedBuffer). buffer points into the SENDER's address
 * space; the kernel copies length bytes to the receiver and
 * rewrites buffer, and for HAS_PARENT also rewrites the pointer
 * field at parent_offset inside the parent object's copy. The
 * shim must do the same: delivering the sender VA verbatim made
 * hwservicemanager dereference a client pointer and SIGSEGV. */
struct binder_buffer_object {
    uint32_t type;
    uint32_t flags;
    uint64_t buffer;
    uint64_t length;
    uint64_t parent;
    uint64_t parent_offset;
};
#define BINDER_BUFFER_FLAG_HAS_PARENT 0x01U

#define BINDER_WRITE_READ IOC(3, 'b', 1, sizeof(struct binder_write_read))
/* Ioctl numbers audited against kernel UAPI binder.h: argument
 * sizes are part of the number. SET_MAX_THREADS is _IOW('b',5,__u32)
 * (size 4, 0x40046205); with size 8 it never matched and every
 * libbinder process got -EINVAL on device (clients survived, but
 * max_threads stayed 0 so BR_SPAWN_LOOPER logic never engaged). */
#define BINDER_SET_IDLE_TIMEOUT IOC(IOC_WRITE, 'b', 3, 8) /* __s64 */
#define BINDER_SET_MAX_THREADS IOC(IOC_WRITE, 'b', 5, 4) /* __u32 */
#define BINDER_SET_IDLE_PRIORITY IOC(IOC_WRITE, 'b', 6, 4)
#define BINDER_SET_CONTEXT_MGR IOC(IOC_WRITE, 'b', 7, 4)
#define BINDER_THREAD_EXIT IOC(IOC_WRITE, 'b', 8, 4)
#define BINDER_VERSION IOC(3, 'b', 9, 4)
/* NB: size is sizeof(flat_binder_object)=24. With 16 the ioctl
 * number never matched libbinder's, SET_CONTEXT_MGR_EXT fell into
 * "unknown ioctl" and the real servicemanager never claimed the
 * context manager on device (registry kept answering Found 0). */
#define BINDER_SET_CONTEXT_MGR_EXT \
    IOC(IOC_WRITE, 'b', 13, sizeof(struct flat_binder_object))
#define BINDER_FREEZE IOC(3, 'b', 14, 12) /* binder_freeze_info */
#define BINDER_GET_NODE_DEBUG_INFO IOC(3, 'b', 15, 24)
#define BINDER_ENABLE_ONEWAY_SPAM_DETECTION IOC(IOC_WRITE, 'b', 16, 4)
#define BINDER_GET_NODE_INFO_FOR_REF IOC(3, 'b', 17, 24)
#define BINDER_GET_EXTENDED_ERROR IOC(IOC_READ, 'b', 18, 12)
#define BINDER_PROTOCOL_VERSION 8

#define BC_TRANSACTION IOC(IOC_WRITE, 'c', 0, sizeof(struct binder_txn_data))
#define BC_REPLY IOC(IOC_WRITE, 'c', 1, sizeof(struct binder_txn_data))
#define BC_ACQUIRE_RESULT IOC(IOC_WRITE, 'c', 2, 4)
#define BC_FREE_BUFFER IOC(IOC_WRITE, 'c', 3, 8)
#define BC_INCREFS IOC(IOC_WRITE, 'c', 4, 4)
#define BC_ACQUIRE IOC(IOC_WRITE, 'c', 5, 4)
#define BC_RELEASE IOC(IOC_WRITE, 'c', 6, 4)
#define BC_DECREFS IOC(IOC_WRITE, 'c', 7, 4)
#define BC_INCREFS_DONE IOC(IOC_WRITE, 'c', 8, sizeof(struct binder_ptr_cookie))
#define BC_ACQUIRE_DONE IOC(IOC_WRITE, 'c', 9, sizeof(struct binder_ptr_cookie))
#define BC_ATTEMPT_ACQUIRE IOC(IOC_WRITE, 'c', 10, sizeof(struct binder_pri_desc))
#define BC_REGISTER_LOOPER IOC(IOC_NONE, 'c', 11, 0) /* _IO */
#define BC_ENTER_LOOPER IOC(IOC_NONE, 'c', 12, 0) /* _IO */
#define BC_EXIT_LOOPER IOC(IOC_NONE, 'c', 13, 0) /* _IO */
#define BC_REQUEST_DEATH_NOTIFICATION \
    IOC(IOC_WRITE, 'c', 14, sizeof(struct binder_handle_cookie))
#define BC_CLEAR_DEATH_NOTIFICATION \
    IOC(IOC_WRITE, 'c', 15, sizeof(struct binder_handle_cookie))
#define BC_DEAD_BINDER_DONE IOC(IOC_WRITE, 'c', 16, 8)
#define BC_TRANSACTION_SG IOC(IOC_WRITE, 'c', 17, sizeof(struct binder_txn_data) + 8)
#define BC_REPLY_SG IOC(IOC_WRITE, 'c', 18, sizeof(struct binder_txn_data) + 8)

#define BR_ERROR IOC(IOC_READ, 'r', 0, 4)
#define BR_OK IOC(IOC_NONE, 'r', 1, 0) /* _IO */
#define BR_TRANSACTION IOC(IOC_READ, 'r', 2, sizeof(struct binder_txn_data))
#define BR_REPLY IOC(IOC_READ, 'r', 3, sizeof(struct binder_txn_data))
#define BR_ACQUIRE_RESULT IOC(IOC_READ, 'r', 4, 4)
#define BR_DEAD_REPLY IOC(IOC_NONE, 'r', 5, 0) /* _IO */
#define BR_TRANSACTION_COMPLETE IOC(IOC_NONE, 'r', 6, 0) /* _IO */
#define BR_INCREFS IOC(IOC_READ, 'r', 7, sizeof(struct binder_ptr_cookie))
#define BR_ACQUIRE IOC(IOC_READ, 'r', 8, sizeof(struct binder_ptr_cookie))
#define BR_RELEASE IOC(IOC_READ, 'r', 9, sizeof(struct binder_ptr_cookie))
#define BR_DECREFS IOC(IOC_READ, 'r', 10, sizeof(struct binder_ptr_cookie))
#define BR_ATTEMPT_ACQUIRE IOC(IOC_READ, 'r', 11, 24) /* pri_ptr_cookie */
#define BR_NOOP IOC(IOC_NONE, 'r', 12, 0) /* _IO */
#define BR_SPAWN_LOOPER IOC(IOC_NONE, 'r', 13, 0) /* _IO */
#define BR_FINISHED IOC(IOC_NONE, 'r', 14, 0) /* _IO */
#define BR_DEAD_BINDER IOC(IOC_READ, 'r', 15, 8)
#define BR_CLEAR_DEATH_NOTIFICATION_DONE IOC(IOC_READ, 'r', 16, 8)
#define BR_FAILED_REPLY IOC(IOC_NONE, 'r', 17, 0) /* _IO */
#define BR_FROZEN_REPLY IOC(IOC_NONE, 'r', 18, 0) /* _IO */
#define BR_TRANSACTION_SEC_CTX \
    IOC(IOC_READ, 'r', 2, sizeof(struct binder_txn_data) + 8)
#define FLAT_BINDER_FLAG_TXN_SECURITY_CTX 0x1000U

#define BINDER_TYPE_BINDER 0x73622a85U
#define BINDER_TYPE_WEAK_BINDER 0x77622a85U
#define BINDER_TYPE_HANDLE 0x73682a85U
#define BINDER_TYPE_WEAK_HANDLE 0x77682a85U
#define BINDER_TYPE_FD 0x66642a85U
#define BINDER_TYPE_FDA 0x66646185U
#define BINDER_TYPE_PTR 0x70742a85U
#define FLAT_BINDER_FLAG_ACCEPTS_FDS 0x100U
#define TF_ONE_WAY 0x01U
#define PING_TRANSACTION 0x5f504e47U
#define INTERFACE_TRANSACTION 0x5f4e5446U

struct bnode {
    uint64_t id;
    pid_t owner; /* tgid */
    int domain;
    uint64_t ptr, cookie;
    int alive;
    int want_secctx;
    int virt; /* 0 = guest node; else supervisor virtual service kind
                 (VIRT_* below, P4b SurfaceFlinger subset) */
    int strong_total, weak_total;
    int registry_refs; /* fix88: supervisor-registry strong+weak
                          refs (addService / notification callback),
                          like the real servicemanager's handle */
    struct bnode *next;
};
struct bhandle {
    uint32_t handle;
    uint64_t node;
    int strong, weak;
    struct bhandle *next;
};
struct bdeath {
    uint64_t node;
    uint64_t cookie;
    struct bdeath *next;
};
struct btxn {
    uint64_t id;
    int domain;
    pid_t from_tgid, from_tid;
    pid_t to_tgid, to_tid; /* to_tid!=0: reply for that thread */
    uint64_t node;
    uint64_t target_ptr, target_cookie;
    uint32_t code, flags;
    unsigned char *data;
    size_t data_size;
    uint64_t *offsets;
    size_t offsets_size;
    int is_reply;
    int want_secctx;
    char secctx[64]; /* sender SELinux context for SEC_CTX delivery */
    int pre_transformed; /* supervisor parcel: objects already in
                            receiver terms, do not translate */
    /* Supervisor parcels carrying fds (P4b gralloc memfd): fd
     * objects in data have placeholder fd numbers; at delivery
     * install_fds[i] is ADDFD'ed into the receiver and patched
     * into the object at install_fd_offsets[i]. */
    int install_fds[4];
    size_t install_fd_offsets[4];
    int n_install_fds;
    struct btxn *next;
};
struct bcmd {
    unsigned char *buf;
    size_t len;
    /* 0 = any thread (proc todo: INCREFS/ACQUIRE/DEAD_BINDER...,
     * which libbinder executeCommand handles). Nonzero = only that
     * tid (thread todo: TRANSACTION_COMPLETE/REPLY-family results
     * of a BC_TRANSACTION/BC_REPLY/BC_ATTEMPT_ACQUIRE sent by that
     * thread). Delivering a COMPLETE to a looper thread in
     * getAndExecuteCommand is fatal: executeCommand does not handle
     * it -> "*** BAD COMMAND -2147454458" + looper abort (device,
     * service list/check). Kernel keeps these on the sending
     * thread's todo list; so do we. */
    pid_t target_tid;
    struct bcmd *next;
};
struct barena_alloc {
    size_t offset, size;
    int used;
    struct barena_alloc *next;
};
struct bproc {
    pid_t tgid;
    int domain;
    int alive;
    int nonblock;
    int event_fd; /* supervisor dup of guest binder eventfd, -1 none */
    int max_threads;
    int looper_threads;
    int spawn_looper_pending;
    long wr_count;
    uint32_t next_handle;
    struct bhandle *handles;
    struct bdeath *deaths;
    struct btxn *queue_head, *queue_tail;
    struct bcmd *cmd_head, *cmd_tail;
    struct barena_alloc *arena;
    struct bproc *next;
};
struct bwaiter {
    struct seccomp_notif req;
    pid_t tid, tgid;
    int domain;
    uint64_t wr_addr;
    uint64_t read_buf;
    size_t read_size;
    struct bwaiter *next;
};
struct bthread {
    pid_t tid;
    uint64_t stack[16]; /* incoming sync txn ids awaiting BC_REPLY */
    int depth;
    int looper;
    struct bthread *next;
};
struct bservice {
    char name[160];
    uint64_t node;
    struct bservice *next;
};
struct bcallback {
    char name[160];
    uint64_t node;
    struct bcallback *next;
};

static struct bnode *g_bnodes;
static struct bproc *g_bprocs;
static struct bwaiter *g_bwaiters;
static struct bthread *g_bthreads;
static struct bservice *g_bservices;
static struct bcallback *g_bcallbacks;
static pid_t g_ctx_mgr[3]; /* 0 = supervisor (domain 0) / none */
static int g_ctx_mgr_secctx[3];
/* Context object identity from SET_CONTEXT_MGR[_EXT]: the kernel
 * delivers handle-0 transactions with target.ptr/cookie set to
 * these. Delivering 0/0 makes libbinder executeCommand skip
 * onTransact entirely (cookie is the BBinder*): ping still gets
 * an empty reply, but addService("manager")/listServices never
 * run -- servicemanager claimed, answered, and its table stayed
 * empty (Found 0) on device. */
static uint64_t g_ctx_mgr_ptr[3];
static uint64_t g_ctx_mgr_cookie[3];
/* Context-manager node identity from SET_CONTEXT_MGR[_EXT].
 * The kernel delivers handle-0 transactions with target.ptr /
 * cookie set to these; libbinder executeCommand dispatches via
 * (BBinder*)tr.cookie. Delivering 0/0 (previous behaviour) means
 * onTransact is never called for ping/list/addService: replies
 * come back empty/null and the service table looks empty. */
static uint64_t g_ctx_mgr_ptr[3];
static uint64_t g_ctx_mgr_cookie[3];
static uint64_t g_next_node_id = 1;
static uint64_t g_next_txn_id = 1;
/* in-flight sync transactions, for BC_REPLY routing */
static struct btxn *g_inflight;

static struct bproc *bproc_get(pid_t tgid, int domain, int create) {
    for (struct bproc *p = g_bprocs; p; p = p->next)
        if (p->tgid == tgid && p->domain == domain) return p;
    if (!create) return NULL;
    struct bproc *p = calloc(1, sizeof(*p));
    p->tgid = tgid;
    p->domain = domain;
    p->alive = 1;
    p->event_fd = -1;
    p->next_handle = 1;
    p->next = g_bprocs;
    g_bprocs = p;
    return p;
}
static struct bnode *bnode_by_id(uint64_t id) {
    for (struct bnode *n = g_bnodes; n; n = n->next)
        if (n->id == id) return n;
    return NULL;
}
static struct bnode *bnode_get(pid_t owner, int domain, uint64_t ptr,
                               uint64_t cookie, uint32_t flags) {
    for (struct bnode *n = g_bnodes; n; n = n->next) {
        if (n->owner != owner || n->domain != domain || n->ptr != ptr ||
            !n->alive)
            continue;
        if (n->cookie == cookie)
            return n;
        /* fix85: ptr is the IBinder weakrefs address. Matching on
         * ptr alone resurrects a stale node when the allocator
         * reuses that address for a new binder object after the
         * old one died (nodes here only die with their owner):
         * AMS getService("platform_compat") got the node back as
         * BINDER_TYPE_BINDER with the OLD cookie, whose vtable
         * word was zeroed -> Parcel::unflattenBinder SIGSEGV at
         * [cookie_vtable-24] (fault -24, libbinder+0x7dbb0).
         * A different cookie is a different object: fall through
         * and create a fresh node; old handles keep the old id. */
        fprintf(stderr, "binder: node ptr reuse fix88 owner=%d "
                "domain=%d ptr=%#llx old_cookie=%#llx "
                "new_cookie=%#llx old_node=%lld\n",
                owner, domain, (unsigned long long)ptr,
                (unsigned long long)n->cookie,
                (unsigned long long)cookie, (long long)n->id);
    }
    struct bnode *n = calloc(1, sizeof(*n));
    n->id = g_next_node_id++;
    n->owner = owner;
    n->domain = domain;
    n->ptr = ptr;
    n->cookie = cookie;
    n->alive = 1;
    n->want_secctx = !!(flags & FLAT_BINDER_FLAG_TXN_SECURITY_CTX);
    n->next = g_bnodes;
    g_bnodes = n;
    return n;
}
static struct bthread *bthread_get(pid_t tid) {
    for (struct bthread *t = g_bthreads; t; t = t->next)
        if (t->tid == tid) return t;
    struct bthread *t = calloc(1, sizeof(*t));
    t->tid = tid;
    t->next = g_bthreads;
    g_bthreads = t;
    return t;
}

/* Poll/epoll readiness for the guest binder fd (an eventfd):
 * readable iff work is queued. Supervisor is single-threaded and
 * does all queueing, so signal/drain here is race-free. */
static void binder_signal(struct bproc *p) {
    if (p->event_fd < 0) return;
    uint64_t one = 1;
    ssize_t n = write(p->event_fd, &one, sizeof(one));
    (void)n; /* EAGAIN only at counter saturation; still readable */
}
static void binder_drain(struct bproc *p) {
    if (p->event_fd < 0) return;
    uint64_t v;
    while (read(p->event_fd, &v, sizeof(v)) == (ssize_t)sizeof(v))
        ;
}
static void binder_update_readiness(struct bproc *p) {
    if (p->cmd_head || p->queue_head || p->spawn_looper_pending)
        binder_signal(p);
    else
        binder_drain(p);
}

static void bproc_queue_cmd_tid(struct bproc *p, const void *buf,
                                size_t len, pid_t target_tid) {
    struct bcmd *c = malloc(sizeof(*c));
    c->buf = malloc(len);
    memcpy(c->buf, buf, len);
    c->len = len;
    c->target_tid = target_tid;
    c->next = NULL;
    if (p->cmd_tail) p->cmd_tail->next = c;
    else p->cmd_head = c;
    p->cmd_tail = c;
    binder_signal(p);
}
static void bproc_queue_cmd(struct bproc *p, const void *buf, size_t len) {
    bproc_queue_cmd_tid(p, buf, len, 0);
}
static void bproc_queue_simple_tid(struct bproc *p, uint32_t br,
                                   pid_t target_tid) {
    bproc_queue_cmd_tid(p, &br, 4, target_tid);
}
static void bproc_queue_ptr_cookie(struct bproc *p, uint32_t br,
                                   uint64_t ptr, uint64_t cookie) {
    unsigned char buf[4 + sizeof(struct binder_ptr_cookie)];
    struct binder_ptr_cookie pc = { ptr, cookie };
    memcpy(buf, &br, 4);
    memcpy(buf + 4, &pc, sizeof(pc));
    bproc_queue_cmd(p, buf, sizeof(buf));
}
static void bproc_queue_txn(struct bproc *p, struct btxn *txn) {
    txn->next = NULL;
    if (p->queue_tail) p->queue_tail->next = txn;
    else p->queue_head = txn;
    p->queue_tail = txn;
    binder_signal(p);
}

/* Log one delivered BR stream (cmd names + total bytes) so a
 * libbinder "BAD COMMAND" on device can be matched to exactly
 * what we put in that thread's read buffer. */
static const char *br_name(uint32_t br) {
    switch (br) {
    case BR_ERROR: return "ERROR";
    case BR_OK: return "OK";
    case BR_TRANSACTION: return "TRANSACTION";
    case BR_REPLY: return "REPLY";
    case BR_ACQUIRE_RESULT: return "ACQUIRE_RESULT";
    case BR_DEAD_REPLY: return "DEAD_REPLY";
    case BR_TRANSACTION_COMPLETE: return "TRANSACTION_COMPLETE";
    case BR_INCREFS: return "INCREFS";
    case BR_ACQUIRE: return "ACQUIRE";
    case BR_RELEASE: return "RELEASE";
    case BR_DECREFS: return "DECREFS";
    case BR_ATTEMPT_ACQUIRE: return "ATTEMPT_ACQUIRE";
    case BR_NOOP: return "NOOP";
    case BR_SPAWN_LOOPER: return "SPAWN_LOOPER";
    case BR_FINISHED: return "FINISHED";
    case BR_DEAD_BINDER: return "DEAD_BINDER";
    case BR_CLEAR_DEATH_NOTIFICATION_DONE: return "CLEAR_DEATH_DONE";
    case BR_FAILED_REPLY: return "FAILED_REPLY";
    case BR_FROZEN_REPLY: return "FROZEN_REPLY";
    case BR_TRANSACTION_SEC_CTX: return "TRANSACTION_SEC_CTX";
    default: return "?";
    }
}
static size_t br_cmd_len(uint32_t br) {
    switch (br) {
    case BR_TRANSACTION: case BR_REPLY:
        return 4 + sizeof(struct binder_txn_data);
    case BR_TRANSACTION_SEC_CTX:
        return 4 + sizeof(struct binder_txn_data) + 8;
    case BR_INCREFS: case BR_ACQUIRE: case BR_RELEASE:
    case BR_DECREFS:
        return 4 + sizeof(struct binder_ptr_cookie);
    case BR_ATTEMPT_ACQUIRE:
        return 4 + 24; /* binder_pri_ptr_cookie */
    case BR_ERROR: case BR_ACQUIRE_RESULT:
        return 8;
    case BR_DEAD_BINDER: case BR_CLEAR_DEATH_NOTIFICATION_DONE:
        return 12;
    default:
        return 4;
    }
}
static void binder_log_br_stream(pid_t tid, const unsigned char *buf,
                                 size_t len) {
    fprintf(g_log, "  binder: BR -> tid %d (%zu bytes):", tid, len);
    size_t pos = 0;
    while (pos + 4 <= len) {
        uint32_t br;
        memcpy(&br, buf + pos, 4);
        fprintf(g_log, " %s", br_name(br));
        size_t n = br_cmd_len(br);
        if (n == 0 || pos + n > len) {
            fprintf(g_log, " [truncated]");
            break;
        }
        pos += n;
    }
    if (pos != len) fprintf(g_log, " [pos %zu != len]", pos);
    fprintf(g_log, "\n");
}

/* Queue a generated BR stream (flush read_size=0, or overflow)
 * split into individual commands, each pinned to the sending tid:
 * these are results of that thread's write side, so no other
 * thread may ever read them. */
static void bproc_queue_br_stream_tid(struct bproc *p,
                                      const unsigned char *buf,
                                      size_t len, pid_t tid) {
    size_t pos = 0;
    while (pos + 4 <= len) {
        uint32_t br;
        memcpy(&br, buf + pos, 4);
        size_t n = br_cmd_len(br);
        if (n == 0 || pos + n > len) n = len - pos;
        bproc_queue_cmd_tid(p, buf + pos, n, tid);
        pos += n;
    }
}

/* Append queued cmds deliverable to tid (target 0 or tid) to out,
 * skipping cmds pinned to other threads, whole commands only.
 * Returns bytes appended. */
static size_t binder_collect_cmds(struct bproc *p, pid_t tid,
                                  unsigned char *out, size_t cap) {
    size_t used = 0;
    struct bcmd **pp = &p->cmd_head;
    while (*pp) {
        struct bcmd *c = *pp;
        if ((c->target_tid == 0 || c->target_tid == tid) &&
            used + c->len <= cap) {
            memcpy(out + used, c->buf, c->len);
            used += c->len;
            *pp = c->next;
            free(c->buf);
            free(c);
        } else {
            pp = &c->next;
        }
    }
    p->cmd_tail = NULL;
    for (struct bcmd *c = p->cmd_head; c; c = c->next)
        p->cmd_tail = c;
    return used;
}
static int binder_has_cmd_for(struct bproc *p, pid_t tid) {
    for (struct bcmd *c = p->cmd_head; c; c = c->next)
        if (c->target_tid == 0 || c->target_tid == tid) return 1;
    return 0;
}
/* First queued txn deliverable to tid: replies only to their
 * sender tid, incoming txns to any thread. Skips (does not block
 * on) a reply pinned to another thread. */
static struct btxn *binder_first_txn_for(struct bproc *p, pid_t tid) {
    for (struct btxn *txn = p->queue_head; txn; txn = txn->next)
        if (!txn->to_tid || txn->to_tid == tid) return txn;
    return NULL;
}
static void binder_unlink_txn(struct bproc *p, struct btxn *txn) {
    struct btxn **pp = &p->queue_head;
    while (*pp && *pp != txn) pp = &(*pp)->next;
    if (*pp) *pp = txn->next;
    p->queue_tail = NULL;
    for (struct btxn *t = p->queue_head; t; t = t->next)
        p->queue_tail = t;
}

/* Arena allocator (supervisor-side bookkeeping per process). */
static size_t barena_alloc(struct bproc *p, size_t size) {
    size = (size + 7) & ~(size_t)7;
    if (size == 0) size = 8;
    for (struct barena_alloc *a = p->arena; a; a = a->next) {
        if (!a->used && a->size >= size) {
            a->used = 1;
            return a->offset;
        }
    }
    size_t off = 0;
    for (struct barena_alloc *a = p->arena; a; a = a->next)
        if (a->offset + a->size > off) off = a->offset + a->size;
    if (off + size > BINDER_ARENA_SIZE) return (size_t)-1;
    struct barena_alloc *a = calloc(1, sizeof(*a));
    a->offset = off;
    a->size = size;
    a->used = 1;
    a->next = p->arena;
    p->arena = a;
    return off;
}
static void barena_free(struct bproc *p, uint64_t guest_ptr) {
    if (!g_binder_arena || guest_ptr < g_binder_arena ||
        guest_ptr >= g_binder_arena + BINDER_ARENA_SIZE)
        return;
    size_t off = guest_ptr - g_binder_arena;
    for (struct barena_alloc *a = p->arena; a; a = a->next)
        if (a->offset == off) a->used = 0;
}

/* Sender-side copies of BINDER_TYPE_PTR buffers, prepared before
 * arena allocation and written into the receiver's arena beside
 * the parcel (fix8). extra = aligned bytes the copies need. */
struct binder_ptr_copy {
    size_t obj_index; /* index into txn offsets */
    size_t obj_off;   /* offset of the object in txn data */
    struct binder_buffer_object obj;
    uint64_t sender_buffer;
    unsigned char *buf;
    size_t len;
    size_t rel; /* offset within the arena allocation */
};
static void binder_ptr_copies_free(struct binder_ptr_copy *copies,
                                   size_t n) {
    if (!copies) return;
    for (size_t i = 0; i < n; i++) free(copies[i].buf);
    free(copies);
}
static int binder_ptr_copies_prepare(struct btxn *txn,
                                     struct binder_ptr_copy **out,
                                     size_t *nout, size_t *extra) {
    *out = NULL; *nout = 0; *extra = 0;
    size_t noff = txn->offsets_size / sizeof(uint64_t);
    if (!noff || txn->pre_transformed || txn->from_tgid <= 0)
        return 0;
    struct binder_ptr_copy *copies = calloc(noff, sizeof(*copies));
    if (!copies) return -1;
    size_t n = 0;
    for (size_t i = 0; i < noff; i++) {
        uint64_t off = txn->offsets[i];
        if (off + 4 > txn->data_size) continue;
        uint32_t type;
        memcpy(&type, txn->data + off, 4);
        if (type != BINDER_TYPE_PTR) continue;
        if (off + sizeof(struct binder_buffer_object) >
                txn->data_size)
            goto fail;
        struct binder_ptr_copy *c = &copies[n];
        c->obj_index = i;
        c->obj_off = (size_t)off;
        memcpy(&c->obj, txn->data + off, sizeof(c->obj));
        c->sender_buffer = c->obj.buffer;
        if (c->obj.length > 1024 * 1024) goto fail;
        c->len = (size_t)c->obj.length;
        c->buf = malloc(c->len ? c->len : 1);
        if (!c->buf) goto fail;
        n++; /* count before read so fail path frees buf */
        if (c->len &&
            child_read(txn->from_tgid, (uintptr_t)c->obj.buffer,
                       c->buf, c->len) != (ssize_t)c->len)
            goto fail;
        *extra += (c->len + 7) & ~(size_t)7;
    }
    *out = copies; *nout = n;
    return 0;
fail:
    binder_ptr_copies_free(copies, n);
    return -1;
}
/* Assign arena addresses to prepared copies, patch the objects in
 * txn data to point at the copies, and patch each embedded
 * object's pointer field inside its parent copy. base_rel is the
 * allocation-relative offset where the copies start. */
static void binder_ptr_copies_assign(struct btxn *txn,
                                     struct binder_ptr_copy *copies,
                                     size_t n, uintptr_t arena_base,
                                     size_t base_rel) {
    size_t rel = base_rel;
    for (size_t i = 0; i < n; i++) {
        copies[i].rel = rel;
        rel += (copies[i].len + 7) & ~(size_t)7;
        copies[i].obj.buffer = arena_base + copies[i].rel;
        memcpy(txn->data + copies[i].obj_off, &copies[i].obj,
               sizeof(copies[i].obj));
    }
    for (size_t i = 0; i < n; i++) {
        if (!(copies[i].obj.flags & BINDER_BUFFER_FLAG_HAS_PARENT))
            continue;
        for (size_t j = 0; j < n; j++) {
            if (copies[j].obj_index != copies[i].obj.parent)
                continue;
            uint64_t poff = copies[i].obj.parent_offset;
            if (poff + 8 <= copies[j].len) {
                uint64_t addr = arena_base + copies[i].rel;
                memcpy(copies[j].buf + poff, &addr, 8);
            }
            break;
        }
    }
}
static void binder_ptr_copies_restore(struct btxn *txn,
                                      struct binder_ptr_copy *copies,
                                      size_t n) {
    for (size_t i = 0; i < n; i++) {
        copies[i].obj.buffer = copies[i].sender_buffer;
        memcpy(txn->data + copies[i].obj_off, &copies[i].obj,
               sizeof(copies[i].obj));
    }
}
/* Last resort when a PTR buffer cannot be copied: never deliver
 * the sender's VA to another process. */
static void binder_ptr_zero_objects(struct btxn *txn) {
    size_t noff = txn->offsets_size / sizeof(uint64_t);
    for (size_t i = 0; i < noff; i++) {
        uint64_t off = txn->offsets[i];
        if (off + sizeof(struct binder_buffer_object) >
                txn->data_size)
            continue;
        struct binder_buffer_object o;
        memcpy(&o, txn->data + off, sizeof(o));
        if (o.type != BINDER_TYPE_PTR) continue;
        o.buffer = 0;
        memcpy(txn->data + off, &o, sizeof(o));
    }
}

/* Get or create receiver handle for node. On first creation, queue
 * BR_INCREFS/BR_ACQUIRE to the owner like the kernel does. */
static uint32_t bhandle_for(struct bproc *p, struct bnode *node) {
    for (struct bhandle *h = p->handles; h; h = h->next)
        if (h->node == node->id) return h->handle;
    struct bhandle *h = calloc(1, sizeof(*h));
    h->handle = p->next_handle++;
    h->node = node->id;
    h->next = p->handles;
    p->handles = h;
    if (node->owner != p->tgid) {
        struct bproc *owner = bproc_get(node->owner, node->domain, 0);
        if (owner && owner->alive) {
            bproc_queue_ptr_cookie(owner, BR_INCREFS, node->ptr,
                                   node->cookie);
            bproc_queue_ptr_cookie(owner, BR_ACQUIRE, node->ptr,
                                   node->cookie);
        }
    }
    return h->handle;
}
static struct bhandle *bhandle_lookup(struct bproc *p, uint32_t handle) {
    for (struct bhandle *h = p->handles; h; h = h->next)
        if (h->handle == handle) return h;
    return NULL;
}

static int pidfd_getfd_from(pid_t pid, int fd) {
#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif
#ifndef SYS_pidfd_getfd
#define SYS_pidfd_getfd 438
#endif
    int pidfd = syscall(SYS_pidfd_open, pid, 0);
    if (pidfd < 0) return -errno;
    int r = syscall(SYS_pidfd_getfd, pidfd, fd, 0);
    int e = errno;
    close(pidfd);
    return r < 0 ? -e : r;
}

/* Forward declarations for delivery/wake. */
static void binder_try_deliver(int nfd, struct bproc *p);
static void binder_proc_died(int nfd, pid_t tgid);
static int binder_proc_gone(pid_t pid);

/* Transform parcel objects for receiver; installs fds into receiver
 * via its pending notify req. data/offsets are supervisor copies. */
static void binder_transform_parcel(int nfd, struct bwaiter *w,
                                    struct bproc *to, struct btxn *txn) {
    size_t noff = txn->offsets_size / sizeof(uint64_t);
    for (size_t i = 0; i < noff; i++) {
        uint64_t off = txn->offsets[i];
        if (off + 4 > txn->data_size) continue;
        uint32_t type;
        memcpy(&type, txn->data + off, 4);
        if ((type == BINDER_TYPE_BINDER || type == BINDER_TYPE_WEAK_BINDER) &&
            off + sizeof(struct flat_binder_object) <= txn->data_size) {
            struct flat_binder_object *o =
                (struct flat_binder_object *)(txn->data + off);
            if (o->u.binder == 0) continue; /* null binder */
            struct bnode *node = bnode_get(txn->from_tgid, txn->domain,
                                           o->u.binder, o->cookie, o->flags);
            if (to->tgid == txn->from_tgid) continue; /* back to owner */
            uint32_t handle = bhandle_for(to, node);
            o->type = type == BINDER_TYPE_BINDER ? BINDER_TYPE_HANDLE
                                                 : BINDER_TYPE_WEAK_HANDLE;
            o->u.handle = handle;
            o->cookie = 0;
        } else if ((type == BINDER_TYPE_HANDLE ||
                    type == BINDER_TYPE_WEAK_HANDLE) &&
                   off + sizeof(struct flat_binder_object) <= txn->data_size) {
            struct flat_binder_object *o =
                (struct flat_binder_object *)(txn->data + off);
            struct bproc *from = bproc_get(txn->from_tgid, txn->domain, 0);
            struct bhandle *h = from ? bhandle_lookup(from, o->u.handle)
                                     : NULL;
            struct bnode *node = h ? bnode_by_id(h->node) : NULL;
            if (!node) {
                o->type = BINDER_TYPE_BINDER;
                o->u.binder = 0;
                o->cookie = 0;
                continue;
            }
            if (node->owner == to->tgid) {
                fprintf(stderr, "binder: handle back to owner fix88 "
                        "node=%lld owner=%d ptr=%#llx cookie=%#llx\n",
                        (long long)node->id, node->owner,
                        (unsigned long long)node->ptr,
                        (unsigned long long)node->cookie);
                /* sending a handle back to its owner: becomes the
                 * local binder object again */
                o->type = type == BINDER_TYPE_HANDLE ? BINDER_TYPE_BINDER
                                                     : BINDER_TYPE_WEAK_BINDER;
                o->u.binder = node->ptr;
                o->cookie = node->cookie;
            } else {
                o->u.handle = bhandle_for(to, node);
                o->cookie = 0;
            }
        } else if (type == BINDER_TYPE_FD &&
                   off + sizeof(struct binder_fd_object) <= txn->data_size) {
            struct binder_fd_object *o =
                (struct binder_fd_object *)(txn->data + off);
            int sfd = pidfd_getfd_from(txn->from_tgid, (int)o->fd);
            if (sfd < 0) {
                fprintf(g_log, "  binder: pidfd_getfd(%d,%u): %s\n",
                        txn->from_tgid, o->fd, strerror(-sfd));
                o->fd = (uint32_t)-1;
                continue;
            }
            int gfd = install_fd_into(nfd, &w->req, sfd, 0, 0);
            close(sfd);
            if (gfd < 0) {
                fprintf(g_log, "  binder: ADDFD into %d: %s\n",
                        to->tgid, strerror(-gfd));
                o->fd = (uint32_t)-1;
            } else {
                fprintf(g_log, "  binder: fd %u (%d) -> %d (%d)\n",
                        o->fd, txn->from_tgid, gfd, to->tgid);
                o->fd = (uint32_t)gfd;
            }
        } else if (type == BINDER_TYPE_FDA) {
            fprintf(g_log, "  binder: FDA object not translated (P3)\n");
        }
    }
}

/* Build one BR_TRANSACTION/BR_REPLY command into out buffer.
 * Returns length, or 0 if it does not fit / arena exhausted. */
static size_t binder_build_txn_cmd(int nfd, struct bwaiter *w,
                                   struct bproc *to, struct btxn *txn,
                                   unsigned char *out, size_t cap) {
    int secctx = txn->want_secctx && !txn->is_reply;
    size_t need = 4 + sizeof(struct binder_txn_data) + (secctx ? 8 : 0);
    if (need > cap) return 0;
    if (!txn->pre_transformed)
        binder_transform_parcel(nfd, w, to, txn);
    /* Supervisor parcel fd objects (P4b gralloc): install the
     * supervisor fd into the receiver via its pending notify and
     * patch the placeholder fd number in the parcel copy. */
    for (int i = 0; i < txn->n_install_fds; i++) {
        size_t off = txn->install_fd_offsets[i];
        if (off + sizeof(struct binder_fd_object) > txn->data_size)
            continue;
        int gfd = install_fd_into(nfd, &w->req, txn->install_fds[i],
                                  0, 0);
        struct binder_fd_object *o =
            (struct binder_fd_object *)(txn->data + off);
        o->fd = gfd >= 0 ? (uint32_t)gfd : (uint32_t)-1;
        fprintf(g_log, "  binder: supervisor fd %d -> %d (%d)\n",
                txn->install_fds[i], gfd, to->tgid);
    }
    const char *ctxstr = txn->secctx[0] ? txn->secctx
                                        : FAKE_SELINUX_CONTEXT;
    size_t ctxlen = strlen(ctxstr) + 1;
    /* HIDL BINDER_TYPE_PTR buffers live outside the parcel in the
     * sender; copy them into the receiver arena like the kernel
     * (fix8). Same-process delivery keeps the sender pointers. */
    struct binder_ptr_copy *ptrs = NULL;
    size_t nptrs = 0, ptr_extra = 0;
    if (to->tgid != txn->from_tgid &&
        binder_ptr_copies_prepare(txn, &ptrs, &nptrs,
                                  &ptr_extra) < 0) {
        fprintf(g_log, "  binder: PTR buffer copy failed code=%u "
                "%d -> %d, zeroing objects\n",
                txn->code, txn->from_tgid, to->tgid);
        binder_ptr_zero_objects(txn);
        ptrs = NULL; nptrs = 0; ptr_extra = 0;
    }
    size_t base = txn->data_size + txn->offsets_size +
                  (secctx ? ctxlen : 0);
    size_t ptr_base = (base + 7) & ~(size_t)7;
    size_t total = ptr_base + ptr_extra;
    size_t aoff = barena_alloc(to, total ? total : 8);
    if (aoff == (size_t)-1) {
        fprintf(g_log, "  binder: arena exhausted for pid %d\n", to->tgid);
        binder_ptr_copies_free(ptrs, nptrs);
        return 0;
    }
    uintptr_t buf_addr = g_binder_arena + aoff;
    if (nptrs)
        binder_ptr_copies_assign(txn, ptrs, nptrs, buf_addr,
                                 ptr_base);
    if (txn->data_size &&
        child_write(to->tgid, buf_addr, txn->data, txn->data_size) < 0) {
        binder_ptr_copies_restore(txn, ptrs, nptrs);
        binder_ptr_copies_free(ptrs, nptrs);
        return 0;
    }
    if (txn->offsets_size &&
        child_write(to->tgid, buf_addr + txn->data_size, txn->offsets,
                    txn->offsets_size) < 0) {
        binder_ptr_copies_restore(txn, ptrs, nptrs);
        binder_ptr_copies_free(ptrs, nptrs);
        return 0;
    }
    if (secctx)
        child_write(to->tgid,
                    buf_addr + txn->data_size + txn->offsets_size,
                    ctxstr, ctxlen);
    for (size_t i = 0; i < nptrs; i++)
        if (ptrs[i].len)
            child_write(to->tgid, buf_addr + ptrs[i].rel,
                        ptrs[i].buf, ptrs[i].len);
    if (nptrs)
        fprintf(g_log, "  binder: copied %zu PTR buffers (%zu bytes) "
                "%d -> %d\n", nptrs, ptr_extra, txn->from_tgid,
                to->tgid);
    binder_ptr_copies_free(ptrs, nptrs);
    uint32_t br = txn->is_reply ? BR_REPLY
                  : secctx      ? BR_TRANSACTION_SEC_CTX
                                : BR_TRANSACTION;
    struct binder_txn_data tr;
    memset(&tr, 0, sizeof(tr));
    tr.target.ptr = txn->is_reply ? 0 : txn->target_ptr;
    tr.cookie = txn->is_reply ? 0 : txn->target_cookie;
    tr.code = txn->code;
    tr.flags = txn->flags;
    tr.sender_pid = txn->from_tgid;
    tr.sender_euid = g_uid;
    tr.data_size = txn->data_size;
    tr.offsets_size = txn->offsets_size;
    tr.data.ptr.buffer = buf_addr;
    tr.data.ptr.offsets = buf_addr + txn->data_size;
    memcpy(out, &br, 4);
    memcpy(out + 4, &tr, sizeof(tr));
    if (secctx) {
        uint64_t ctx_addr = buf_addr + txn->data_size + txn->offsets_size;
        memcpy(out + 4 + sizeof(tr), &ctx_addr, 8);
    }
    if (!txn->is_reply && !(txn->flags & TF_ONE_WAY)) {
        struct bthread *th = bthread_get(w->tid);
        if (th->depth < 16) th->stack[th->depth++] = txn->id;
    }
    fprintf(g_log, "  binder: deliver %s code=%u %d -> %d (%zu bytes "
            "off=%zu target=%#llx/%#llx secctx=%s)\n",
            txn->is_reply ? "BR_REPLY" : "BR_TRANSACTION", txn->code,
            txn->from_tgid, to->tgid, txn->data_size,
            txn->offsets_size,
            (unsigned long long)txn->target_ptr,
            (unsigned long long)txn->target_cookie,
            secctx ? ctxstr : "-");
    return need;
}

static void btxn_free(struct btxn *txn) {
    free(txn->data);
    free(txn->offsets);
    free(txn);
}

/* Wake one waiter of proc p if there is anything deliverable to
 * it. Thread affinity (kernel todo semantics):
 *  - reply txns and pinned cmds (COMPLETE etc.) only to their tid;
 *  - incoming txns prefer a looper thread (getAndExecuteCommand),
 *    else any waiting thread (nested txn in talkWithDriver);
 *  - SPAWN_LOOPER only to a non-looper thread (talkWithDriver
 *    spawns the pooled thread; executeCommand must not see it). */
static void binder_try_deliver(int nfd, struct bproc *p) {
    if (!p || !p->alive) return;
    if (!p->cmd_head && !p->queue_head && !p->spawn_looper_pending)
        return;
    struct bwaiter *chosen = NULL;
    int best = -1;
    for (struct bwaiter *w = g_bwaiters; w; w = w->next) {
        if (w->tgid != p->tgid || w->domain != p->domain) continue;
        int score = -1;
        struct btxn *txn = binder_first_txn_for(p, w->tid);
        if (txn && txn->to_tid == w->tid) score = 3; /* reply */
        else if (binder_has_cmd_for(p, w->tid)) score = 2;
        else if (txn && bthread_get(w->tid)->looper) score = 2;
        else if (txn) score = 1;
        else if (p->spawn_looper_pending &&
                 !bthread_get(w->tid)->looper) score = 1;
        if (score > best) { best = score; chosen = w; }
    }
    if (!chosen) {
        /* Nobody waiting who may take this work: ask for a looper
         * thread next time a non-looper thread of this process
         * reads, if it may spawn more. */
        if (p->queue_head && p->max_threads > p->looper_threads) {
            p->spawn_looper_pending = 1;
            binder_signal(p);
        }
        return;
    }
    unsigned char *out = malloc(chosen->read_size ? chosen->read_size : 1);
    size_t used = 0;
    if (p->spawn_looper_pending && !bthread_get(chosen->tid)->looper &&
        used + 4 <= chosen->read_size) {
        uint32_t br = BR_SPAWN_LOOPER;
        memcpy(out + used, &br, 4);
        used += 4;
        p->spawn_looper_pending = 0;
    }
    used += binder_collect_cmds(p, chosen->tid, out + used,
                                chosen->read_size - used);
    struct btxn *txn = binder_first_txn_for(p, chosen->tid);
    if (txn) {
        size_t n = binder_build_txn_cmd(nfd, chosen, p, txn, out + used,
                                        chosen->read_size - used);
        if (n > 0) {
            used += n;
            binder_unlink_txn(p, txn);
            btxn_free(txn);
        }
    }
    if (used == 0) {
        free(out);
        binder_update_readiness(p);
        return;
    }
    /* write read buffer + update write_read struct, then answer */
    binder_log_br_stream(chosen->tid, out, used);
    child_write(chosen->tid, chosen->read_buf, out, used);
    struct binder_write_read wr;
    if (child_read(chosen->tid, chosen->wr_addr, &wr, sizeof(wr)) ==
            (ssize_t)sizeof(wr)) {
        wr.read_consumed = used;
        child_write(chosen->tid, chosen->wr_addr, &wr, sizeof(wr));
    }
    free(out);
    /* unlink waiter before responding */
    struct bwaiter **pp = &g_bwaiters;
    while (*pp && *pp != chosen) pp = &(*pp)->next;
    if (*pp) *pp = chosen->next;
    respond(nfd, &chosen->req, 0, 0, 0);
    free(chosen);
    binder_update_readiness(p);
    /* more may be deliverable to other waiters */
    binder_try_deliver(nfd, p);
}

/* --- supervisor IServiceManager (handle 0, binder domain) --------- */
/* Parcel: interface token = i32 strictmode|0x80000000, i32 work
 * source uid, i32 'SYST', String16 descriptor. String16: i32 len,
 * utf16 chars + NUL, padded to 4. Reply: i32 exception (0 = none),
 * then return value. Objects are not 8-aligned in parcels. */
struct parcel_rd {
    const unsigned char *data;
    size_t size, pos;
};
static int32_t parcel_rd_i32(struct parcel_rd *r) {
    if (r->pos + 4 > r->size) return 0;
    int32_t v;
    memcpy(&v, r->data + r->pos, 4);
    r->pos += 4;
    return v;
}
static int64_t parcel_rd_i64(struct parcel_rd *r) {
    if (r->pos + 8 > r->size) return 0;
    int64_t v;
    memcpy(&v, r->data + r->pos, 8);
    r->pos += 8;
    return v;
}
static int parcel_rd_string16(struct parcel_rd *r, char *out, size_t cap) {
    int32_t len = parcel_rd_i32(r);
    if (len < 0) { out[0] = 0; return -1; }
    size_t bytes = ((size_t)(len + 1) * 2 + 3) & ~(size_t)3;
    if (r->pos + bytes > r->size) return -1;
    size_t n = 0;
    for (int32_t i = 0; i < len && n + 1 < cap; i++) {
        uint16_t c;
        memcpy(&c, r->data + r->pos + i * 2, 2);
        out[n++] = c < 128 ? (char)c : '?';
    }
    out[n] = 0;
    r->pos += bytes;
    return 0;
}
struct parcel_wr {
    unsigned char *data;
    size_t size, cap;
    uint64_t offsets[8];
    size_t noffsets;
};
static void parcel_wr_bytes(struct parcel_wr *w, const void *p, size_t n) {
    if (w->size + n > w->cap) {
        w->cap = (w->size + n) * 2 + 64;
        w->data = realloc(w->data, w->cap);
    }
    memcpy(w->data + w->size, p, n);
    w->size += n;
}
static void parcel_wr_i32(struct parcel_wr *w, int32_t v) {
    parcel_wr_bytes(w, &v, 4);
}
static void parcel_wr_string16(struct parcel_wr *w, const char *s) {
    size_t len = strlen(s);
    parcel_wr_i32(w, (int32_t)len);
    size_t bytes = ((len + 1) * 2 + 3) & ~(size_t)3;
    unsigned char *tmp = calloc(1, bytes);
    for (size_t i = 0; i < len; i++) tmp[i * 2] = (unsigned char)s[i];
    parcel_wr_bytes(w, tmp, bytes);
    free(tmp);
}
static void parcel_wr_binder(struct parcel_wr *w, struct bnode *node,
                             struct bproc *to) {
    struct flat_binder_object o;
    memset(&o, 0, sizeof(o));
    if (!node) {
        o.type = BINDER_TYPE_BINDER;
        o.u.binder = 0;
        o.cookie = 0;
    } else if (node->owner == to->tgid) {
        o.type = BINDER_TYPE_BINDER;
        o.flags = FLAT_BINDER_FLAG_ACCEPTS_FDS;
        o.u.binder = node->ptr;
        o.cookie = node->cookie;
    } else {
        o.type = BINDER_TYPE_HANDLE;
        o.flags = FLAT_BINDER_FLAG_ACCEPTS_FDS;
        o.u.handle = bhandle_for(to, node);
        o.cookie = 0;
    }
    if (w->noffsets < 8) w->offsets[w->noffsets++] = w->size;
    parcel_wr_bytes(w, &o, sizeof(o));
    /* trailing stability word (finishFlattenBinder): SYSTEM=12,
     * 0 only for null; readers reject UNDECLARED non-null */
    parcel_wr_i32(w, node ? 12 : 0);
}

static void parcel_wr_i64(struct parcel_wr *w, int64_t v) {
    parcel_wr_bytes(w, &v, 8);
}
static void parcel_wr_string8(struct parcel_wr *w, const char *s) {
    size_t len = strlen(s);
    parcel_wr_i32(w, (int32_t)len);
    size_t bytes = (len + 1 + 3) & ~(size_t)3;
    unsigned char *tmp = calloc(1, bytes);
    memcpy(tmp, s, len);
    parcel_wr_bytes(w, tmp, bytes);
    free(tmp);
}
static int parcel_rd_string8(struct parcel_rd *r, char *out, size_t cap) {
    int32_t len = parcel_rd_i32(r);
    if (len < 0) { out[0] = 0; return -1; }
    size_t bytes = ((size_t)len + 1 + 3) & ~(size_t)3;
    if (r->pos + bytes > r->size) return -1;
    size_t n = (size_t)len < cap - 1 ? (size_t)len : cap - 1;
    memcpy(out, r->data + r->pos, n);
    out[n] = 0;
    r->pos += bytes;
    return 0;
}
/* BINDER_TYPE_FD object; the fd number is a placeholder patched at
 * delivery from txn->install_fds (see binder_build_txn_cmd). The
 * parcel_wr must be the reply parcel of a supervisor txn whose
 * install list the caller fills in parallel. */
static void parcel_wr_fd(struct parcel_wr *w, int install_idx) {
    struct binder_fd_object o;
    memset(&o, 0, sizeof(o));
    o.type = BINDER_TYPE_FD;
    o.fd = 0x534b0000U + (uint32_t)install_idx;
    if (w->noffsets < 8) w->offsets[w->noffsets++] = w->size;
    parcel_wr_bytes(w, &o, sizeof(o));
}

/* fix88: the supervisor registry must hold a strong+weak ref on
 * every node it stores, exactly like the real servicemanager's
 * handle does through the kernel (BR_INCREFS+BR_ACQUIRE to the
 * owner at addService, BR_RELEASE+BR_DECREFS when the last ref
 * goes). Without it, a Java Binder whose only Java ref was a
 * dead local (SystemServer's PlatformCompat: no field, precise
 * GC liveness ends after addService) is collected, its
 * JavaBinder destroyed, and a later own-process checkService
 * reply (BINDER_TYPE_BINDER ptr/cookie, conversion itself
 * correct) hands AMS a cookie whose vtable word is zeroed ->
 * Parcel::unflattenBinder SIGSEGV fault -24 (fix84/fix85 logs,
 * no node-ptr reuse: the node was right, the object was dead).
 * Totals include the registry ref so binder_ref_change only
 * queues BR_RELEASE/BR_DECREFS when holders AND registry are
 * done. Virtual (owner 0) nodes need no ref. */
static void bnode_registry_acquire(int nfd, struct bnode *node) {
    if (!node || node->virt || node->owner == 0 || !node->alive)
        return;
    node->registry_refs++;
    node->strong_total++;
    node->weak_total++;
    struct bproc *owner = bproc_get(node->owner, node->domain, 0);
    fprintf(stderr, "binder: registry acquire fix88 node=%lld "
            "owner=%d refs=%d cookie_nonzero=%d ptr_eq_cookie=%d\n",
            (long long)node->id, node->owner, node->registry_refs,
            node->cookie != 0, node->ptr == node->cookie);
    if (!owner || !owner->alive) return;
    bproc_queue_ptr_cookie(owner, BR_INCREFS, node->ptr, node->cookie);
    bproc_queue_ptr_cookie(owner, BR_ACQUIRE, node->ptr, node->cookie);
    /* deliver now if a waiter exists: cmds collect before the
     * addService reply in the same BR stream, so the owner's
     * libbinder incStrongs before the transact returns */
    binder_try_deliver(nfd, owner);
}
static void bnode_registry_release(int nfd, struct bnode *node) {
    if (!node || node->virt || node->owner == 0 ||
        node->registry_refs <= 0)
        return;
    node->registry_refs--;
    int prev_strong = node->strong_total;
    int prev_weak = node->weak_total;
    node->strong_total--;
    node->weak_total--;
    fprintf(stderr, "binder: registry release fix88 node=%lld "
            "owner=%d refs=%d strong_total=%d weak_total=%d\n",
            (long long)node->id, node->owner, node->registry_refs,
            node->strong_total, node->weak_total);
    if (!node->alive) return;
    struct bproc *owner = bproc_get(node->owner, node->domain, 0);
    if (!owner || !owner->alive) return;
    if (prev_strong > 0 && node->strong_total <= 0)
        bproc_queue_ptr_cookie(owner, BR_RELEASE, node->ptr,
                               node->cookie);
    if (prev_weak > 0 && node->weak_total <= 0)
        bproc_queue_ptr_cookie(owner, BR_DECREFS, node->ptr,
                               node->cookie);
    binder_try_deliver(nfd, owner);
}

static struct bservice *bservice_find(const char *name) {
    for (struct bservice *s = g_bservices; s; s = s->next)
        if (!strcmp(s->name, name)) return s;
    return NULL;
}

/* Answer an IServiceManager transaction in the supervisor.
 * Builds reply parcel into reply_txn (queued to sender). */
static void binder_registry_txn(int nfd, struct bproc *from,
                                struct btxn *txn) {
    struct parcel_rd r = { txn->data, txn->data_size, 0 };
    /* interface token */
    (void)parcel_rd_i32(&r);
    (void)parcel_rd_i32(&r);
    (void)parcel_rd_i32(&r);
    char iface[128] = "";
    parcel_rd_string16(&r, iface, sizeof(iface));
    struct parcel_wr w = { 0 };
    parcel_wr_i32(&w, 0); /* no exception */
    fprintf(g_log, "  binder: registry txn code=%u iface=%s from %d\n",
            txn->code, iface, from->tgid);
    if (txn->code == PING_TRANSACTION) {
        w.size = 0; /* empty reply */
    } else if (txn->code == INTERFACE_TRANSACTION) {
        w.size = 0;
        parcel_wr_string16(&w, "android.os.IServiceManager");
    } else if (txn->code == 1 || txn->code == 2) {
        /* getService / checkService(String) -> IBinder */
        char name[160] = "";
        parcel_rd_string16(&r, name, sizeof(name));
        struct bservice *s = bservice_find(name);
        struct bnode *node = s ? bnode_by_id(s->node) : NULL;
        if (node && !node->alive) node = NULL;
        fprintf(g_log, "  binder: %sService(%s) -> %s\n",
                txn->code == 1 ? "get" : "check", name,
                node ? "found" : "null");
        if (node)
            fprintf(stderr, "binder: %sService(%s) fix88 node=%lld "
                    "owner=%d ptr=%#llx cookie=%#llx\n",
                    txn->code == 1 ? "get" : "check", name,
                    (long long)node->id, node->owner,
                    (unsigned long long)node->ptr,
                    (unsigned long long)node->cookie);
        parcel_wr_binder(&w, node, from);
    } else if (txn->code == 3) {
        /* addService(String, IBinder, boolean, int) -> void */
        char name[160] = "";
        parcel_rd_string16(&r, name, sizeof(name));
        struct bnode *node = NULL;
        if (txn->offsets_size >= sizeof(uint64_t)) {
            uint64_t off = txn->offsets[0];
            if (off + sizeof(struct flat_binder_object) <= txn->data_size) {
                struct flat_binder_object o;
                memcpy(&o, txn->data + off, sizeof(o));
                if (o.type == BINDER_TYPE_BINDER && o.u.binder)
                    node = bnode_get(from->tgid, 0, o.u.binder, o.cookie, o.flags);
                else if (o.type == BINDER_TYPE_HANDLE) {
                    struct bhandle *h = bhandle_lookup(from, o.u.handle);
                    if (h) node = bnode_by_id(h->node);
                }
            }
        }
        if (node && name[0]) {
            struct bservice *s = bservice_find(name);
            if (!s) {
                s = calloc(1, sizeof(*s));
                snprintf(s->name, sizeof(s->name), "%s", name);
                s->next = g_bservices;
                g_bservices = s;
            }
            if (s->node != node->id) {
                /* fix88: registry ref moves to the new node */
                struct bnode *old = bnode_by_id(s->node);
                bnode_registry_acquire(nfd, node);
                if (old) bnode_registry_release(nfd, old);
                s->node = node->id;
            }
            fprintf(g_log, "  binder: addService(%s) owner %d\n", name,
                    node->owner);
            fprintf(stderr, "binder: addService(%s) fix88 node=%lld "
                    "owner=%d ptr=%#llx cookie=%#llx\n", name,
                    (long long)node->id, node->owner,
                    (unsigned long long)node->ptr,
                    (unsigned long long)node->cookie);
            /* notify IServiceCallback registrants: onRegistration
             * (code 1, oneway) */
            for (struct bcallback *cb = g_bcallbacks; cb; cb = cb->next) {
                if (strcmp(cb->name, name)) continue;
                struct bnode *cbnode = bnode_by_id(cb->node);
                if (!cbnode || !cbnode->alive) continue;
                struct parcel_wr cw = { 0 };
                parcel_wr_i32(&cw, (int32_t)0x80000000);
                parcel_wr_i32(&cw, -1);
                parcel_wr_i32(&cw, 0x53595354); /* 'SYST' */
                parcel_wr_string16(&cw, "android.os.IServiceCallback");
                parcel_wr_string16(&cw, name);
                struct bproc *cbproc = bproc_get(cbnode->owner, 0, 0);
                if (!cbproc) { free(cw.data); continue; }
                parcel_wr_binder(&cw, node, cbproc);
                struct btxn *ct = calloc(1, sizeof(*ct));
                ct->id = g_next_txn_id++;
                ct->domain = 0;
                ct->from_tgid = 0;
                ct->to_tgid = cbnode->owner;
                ct->node = cbnode->id;
                ct->target_ptr = cbnode->ptr;
                ct->target_cookie = cbnode->cookie;
                ct->code = 1;
                ct->flags = TF_ONE_WAY;
                ct->pre_transformed = 1;
                ct->data = cw.data;
                ct->data_size = cw.size;
                ct->offsets_size = cw.noffsets * sizeof(uint64_t);
                ct->offsets = malloc(ct->offsets_size ? ct->offsets_size : 8);
                memcpy(ct->offsets, cw.offsets, ct->offsets_size);
                bproc_queue_txn(cbproc, ct);
                binder_try_deliver(nfd, cbproc);
            }
        }
    } else if (txn->code == 4) {
        /* listServices(int) -> String[] */
        int count = 0;
        for (struct bservice *s = g_bservices; s; s = s->next) {
            struct bnode *node = bnode_by_id(s->node);
            if (node && node->alive) count++;
        }
        parcel_wr_i32(&w, count);
        for (struct bservice *s = g_bservices; s; s = s->next) {
            struct bnode *node = bnode_by_id(s->node);
            if (node && node->alive) parcel_wr_string16(&w, s->name);
        }
        fprintf(g_log, "  binder: listServices -> %d\n", count);
    } else if (txn->code == 5 || txn->code == 6) {
        /* register/unregisterForNotifications(String, callback) */
        char name[160] = "";
        parcel_rd_string16(&r, name, sizeof(name));
        struct bnode *node = NULL;
        if (txn->offsets_size >= sizeof(uint64_t)) {
            uint64_t off = txn->offsets[0];
            if (off + sizeof(struct flat_binder_object) <= txn->data_size) {
                struct flat_binder_object o;
                memcpy(&o, txn->data + off, sizeof(o));
                if (o.type == BINDER_TYPE_BINDER && o.u.binder)
                    node = bnode_get(from->tgid, 0, o.u.binder, o.cookie, o.flags);
            }
        }
        if (txn->code == 6 && node) {
            /* fix88: unregister drops the callback + registry ref
             * (previously the callback entry leaked forever) */
            struct bcallback **cpp = &g_bcallbacks;
            while (*cpp) {
                if (!strcmp((*cpp)->name, name) &&
                    (*cpp)->node == node->id) {
                    struct bcallback *dead = *cpp;
                    *cpp = dead->next;
                    free(dead);
                    bnode_registry_release(nfd, node);
                    break;
                }
                cpp = &(*cpp)->next;
            }
        }
        if (txn->code == 5 && node) {
            struct bcallback *cb = calloc(1, sizeof(*cb));
            snprintf(cb->name, sizeof(cb->name), "%s", name);
            cb->node = node->id;
            cb->next = g_bcallbacks;
            g_bcallbacks = cb;
            /* fix88: servicemanager holds the callback binder */
            bnode_registry_acquire(nfd, node);
            /* if already registered, fire immediately */
            struct bservice *s = bservice_find(name);
            struct bnode *svc = s ? bnode_by_id(s->node) : NULL;
            if (svc && svc->alive) {
                struct parcel_wr cw = { 0 };
                parcel_wr_i32(&cw, (int32_t)0x80000000);
                parcel_wr_i32(&cw, -1);
                parcel_wr_i32(&cw, 0x53595354);
                parcel_wr_string16(&cw, "android.os.IServiceCallback");
                parcel_wr_string16(&cw, name);
                parcel_wr_binder(&cw, svc, from);
                struct btxn *ct = calloc(1, sizeof(*ct));
                ct->id = g_next_txn_id++;
                ct->from_tgid = 0;
                ct->to_tgid = from->tgid;
                ct->node = node->id;
                ct->target_ptr = node->ptr;
                ct->target_cookie = node->cookie;
                ct->code = 1;
                ct->flags = TF_ONE_WAY;
                ct->pre_transformed = 1;
                ct->data = cw.data;
                ct->data_size = cw.size;
                ct->offsets_size = cw.noffsets * sizeof(uint64_t);
                ct->offsets = malloc(ct->offsets_size ? ct->offsets_size : 8);
                memcpy(ct->offsets, cw.offsets, ct->offsets_size);
                bproc_queue_txn(from, ct);
            }
        }
        fprintf(g_log, "  binder: %sForNotifications(%s)\n",
                txn->code == 5 ? "register" : "unregister", name);
    } else if (txn->code == 13) {
        /* tryUnregisterService(String, IBinder) -> void */
        char name[160] = "";
        parcel_rd_string16(&r, name, sizeof(name));
        struct bservice *s = bservice_find(name);
        int removed = 0;
        if (s) {
            struct bservice **pp = &g_bservices;
            while (*pp && *pp != s) pp = &(*pp)->next;
            if (*pp) *pp = s->next;
            /* fix88: drop the registry ref with the entry */
            bnode_registry_release(nfd, bnode_by_id(s->node));
            free(s);
            removed = 1;
        }
        (void)removed; /* void return: exception header only */
    } else if (txn->code == 7) {
        /* isDeclared(String) -> boolean: no VINTF declarations */
        parcel_wr_i32(&w, 0);
    } else if (txn->code == 8 || txn->code == 10) {
        /* getDeclaredInstances/getUpdatableNames -> String[] empty */
        parcel_wr_i32(&w, 0);
    } else if (txn->code == 9) {
        /* updatableViaApex(String) -> String null */
        parcel_wr_i32(&w, -1);
    } else if (txn->code == 11) {
        /* getConnectionInfo(String) -> ConnectionInfo null */
        parcel_wr_i32(&w, 0);
    } else if (txn->code == 12) {
        /* registerClientCallback(String, IBinder, callback) -> void */
        fprintf(g_log, "  binder: registerClientCallback (acked)\n");
    } else if (txn->code == 14) {
        /* getServiceDebugInfo() -> ServiceDebugInfo[] */
        int count = 0;
        for (struct bservice *s = g_bservices; s; s = s->next) {
            struct bnode *node = bnode_by_id(s->node);
            if (node && node->alive) count++;
        }
        parcel_wr_i32(&w, count);
        for (struct bservice *s = g_bservices; s; s = s->next) {
            struct bnode *node = bnode_by_id(s->node);
            if (!node || !node->alive) continue;
            parcel_wr_i32(&w, node->owner);
            parcel_wr_string16(&w, s->name);
        }
    } else {
        fprintf(g_log, "  binder: registry unhandled code=%u\n", txn->code);
        /* exception header only: caller sees empty-ish reply */
    }
    if (txn->flags & TF_ONE_WAY) {
        free(w.data);
        return;
    }
    struct btxn *reply = calloc(1, sizeof(*reply));
    reply->id = g_next_txn_id++;
    reply->domain = 0;
    reply->from_tgid = 0;
    reply->to_tgid = from->tgid;
    reply->to_tid = txn->from_tid;
    reply->code = txn->code;
    reply->is_reply = 1;
    reply->pre_transformed = 1;
    reply->data = w.data;
    reply->data_size = w.size;
    reply->offsets_size = w.noffsets * sizeof(uint64_t);
    reply->offsets = malloc(reply->offsets_size ? reply->offsets_size : 8);
    memcpy(reply->offsets, w.offsets, reply->offsets_size);
    bproc_queue_txn(from, reply);
}

/* --- P4b: supervisor ISurfaceComposer subset + fake gralloc ----- */
/* Guest-visible graphics services implemented in the supervisor
 * (docs/P4_DESIGN.md option 1). Transaction codes/descriptors and
 * parcel field order follow A14 libgui where that is established:
 *  - ISurfaceComposer (android.ui.ISurfaceComposer, AIDL):
 *    bootFinished=FIRST+0, createDisplayEventConnection=+1,
 *    createConnection=+2, createDisplay=+3, destroyDisplay=+4,
 *    getPhysicalDisplayIds=+5, getPhysicalDisplayToken=+6
 *    (v34 generated BnSurfaceComposer.h). setTransactionState is
 *    NOT in the AIDL list; it keeps a legacy tag after the AIDL
 *    range in BnSurfaceComposer::ISurfaceComposerTag -- we accept
 *    and log it (see VIRT_SF_SET_TRANSACTION_STATE) but do not yet
 *    parse LayerState; that is the BLAST step.
 *  - ISurfaceComposerClient (android.gui.ISurfaceComposerClient,
 *    AIDL): createSurface=FIRST+0 (name, flags, parent, metadata),
 *    clearLayerFrameStats=+1, getLayerFrameStats=+2,
 *    mirrorSurface=+3, mirrorDisplay=+4, getSchedulingPolicy=+5.
 *    DIVERGENCE: A14 CreateSurfaceResult is {handle, layerId,
 *    layerName, transformHint} and buffers arrive later via BLAST
 *    setBuffer transactions. Our reply appends the
 *    IGraphicBufferProducer binder after handle (pre-BLAST shape)
 *    so a raw client can dequeue/queue directly; real libgui will
 *    need the BLAST path. Documented in docs/P4B_NOTES.md.
 *  - IGraphicBufferProducer (android.gui.IGraphicBufferProducer,
 *    hand-written Bp/Bn): requestBuffer=FIRST+0, dequeueBuffer=+1,
 *    detachBuffer=+2, detachNextBuffer=+3, attachBuffer=+4,
 *    queueBuffer=+5, cancelBuffer=+6, query=+7, connect=+8,
 *    disconnect=+9, setSidebandStream=+10, allocateBuffers=+11,
 *    allowAllocation=+12, setGenerationNumber=+13,
 *    getConsumerName=+14, setMaxDequeuedBufferCount=+15,
 *    setAsyncMode=+16, getNextFrameNumber=+17,
 *    setSharedBufferMode=+18, setAutoRefresh=+19,
 *    setDequeueTimeout=+20, getLastQueuedBuffer=+21,
 *    getUniqueId=+22. dequeue args (w,h,format,usage u64,
 *    getFrameTimestamps bool) and replies (slot, Fence flattenable,
 *    bufferAge u64, [FrameEventHistoryDelta flattenable if bool],
 *    status) -- verified against guest libgui
 *    BpGraphicBufferProducer::dequeueBuffer disassembly (P5a:
 *    writing (slot,0,status) made Parcel::read(Flattenable) see
 *    flattenedLen=0 < Fence minFlattenedSize=4 -> BAD_VALUE -22,
 *    Surface::lock rc=-22 before requestBuffer/mapper).
 *    requestBuffer reply
 *    (nonnull, GraphicBuffer flattenable, status); connect/
 *    queueBuffer reply (QueueBufferOutput flattenable, status)
 *    follow BpGraphicBufferProducer.
 *  - GraphicBuffer flattenable: Parcel writes i32 flattenedLen,
 *    i32 fdCount, payload, then fd objects. Payload GB01 words:
 *    [0]='GB01' [1]=w [2]=h [3]=stride [4]=format [5]=layerCount
 *    [6]=usage-lo [7]=id-hi [8]=id-lo [9]=generation
 *    [10]=numFds [11]=numInts [12]=usage-hi, then handle ints.
 *    Our handle: 1 fd (memfd, RGBA8888 linear) + 2 ints
 *    {'SKGB', slot}. A real libgui client unflatten()s via the
 *    guest gralloc mapper importBuffer, which cannot work in the
 *    sandbox yet -- the raw client parses GB01 itself and mmaps
 *    the memfd. Fake-gralloc mapper substitution is the next step.
 *  - QueueBufferOutput flattenable payload (61B empty, verified
 *    against guest libgui QueueBufferOutput::getFlattenedSize/
 *    flatten/unflatten + FrameEventHistoryDelta, P5a fix10):
 *    u32 width, height, transformHint, numPendingBuffers,
 *    u64 nextFrameNumber, u8 bufferReplaced (bool is ONE byte in
 *    flattenables, not padded i32), u32 maxBufferCount,
 *    FrameEventHistoryDelta (empty = 28B: compositorTiming
 *    3xi64 + u32 count=0), i32 result. Parcel pads payload to 4
 *    before the trailing status i32. The old 40B shape (bool as
 *    i32, delta as one zero word) left 11B for the delta
 *    unflatten, which requires >=28 -> NO_MEMORY -12 from
 *    Surface::unlockAndPost after frame #1 composed.
 *    QueueBufferInput request payload: i64 timestamp, 2xi32,
 *    crop Rect 4xi32, i32 scalingMode, u32 transform, u32
 *    stickyTransform, u8 async, Fence flattenable, Region
 *    surfaceDamage, HdrMetadata, i32 api (fixed part 49B +
 *    fence/region/hdr; 61B when all empty/no-fd).
 * Buffers: memfd RGBA8888, stride=w. On queueBuffer the
 * supervisor composites (single layer: copy) into --frame-file
 * as: u32 magic 'SKFR', u32 w, u32 h, u32 stride_px, u32 seq,
 * then RGBA bytes. The host app polls that file and blits to its
 * SurfaceView. AHardwareBuffer zero-copy present is P4c. */
#define VIRT_SF 1
#define VIRT_SF_CLIENT 2
#define VIRT_GBP 3
#define VIRT_DISPLAY 4
#define VIRT_HANDLE 5
#define VIRT_DUMMY 6 /* generic ok-reply service (audio_policy) */
#define VIRT_APEX 7 /* IApexService subset (fix84) */
#define VIRT_SF_SET_TRANSACTION_STATE 1000 /* legacy tag, TBD exact */

struct vsurf_slot {
    int memfd;
    void *map;
    size_t size;
    int state; /* 0 free, 1 dequeued, 2 queued */
};
struct vsurf {
    uint64_t producer_node, handle_node;
    char name[64];
    uint32_t w, h, format;
    struct vsurf_slot slots[4];
    uint64_t frames;
    struct vsurf *next;
};
static struct vsurf *g_vsurfs;
static uint64_t g_virt_seq = 1;
static uint32_t g_frame_seq;

static struct bnode *virt_node_new(int kind) {
    uint64_t id = g_virt_seq++;
    struct bnode *n = bnode_get(0, 0, 0x534b000000ULL + id,
                                 0x534b000000ULL + id,
                                 FLAT_BINDER_FLAG_ACCEPTS_FDS);
    n->virt = kind;
    return n;
}
static struct vsurf *vsurf_by_producer(uint64_t node) {
    for (struct vsurf *v = g_vsurfs; v; v = v->next)
        if (v->producer_node == node) return v;
    return NULL;
}
/* Pre-register SurfaceFlinger in the supervisor registry. When the
 * real servicemanager claims handle 0, get/checkService(
 * "SurfaceFlinger") is still answered here (see binder_route_txn)
 * because the virtual service cannot register itself with the
 * guest servicemanager. */
static void virt_sf_init(void) {
    struct bnode *sf = virt_node_new(VIRT_SF);
    struct bservice *s = calloc(1, sizeof(*s));
    snprintf(s->name, sizeof(s->name), "SurfaceFlinger");
    s->node = sf->id;
    s->next = g_bservices;
    g_bservices = s;
    /* Guest libgui SurfaceComposerClient resolves the composer
     * as "SurfaceFlingerAIDL" (ISurfaceComposer), while
     * bootanimation main only waits for legacy "SurfaceFlinger".
     * Without this alias SCC gets null and bootanimation stays
     * alive without ever creating a surface (P6 on device). */
    struct bservice *sa = calloc(1, sizeof(*sa));
    snprintf(sa->name, sizeof(sa->name), "SurfaceFlingerAIDL");
    sa->node = sf->id;
    sa->next = g_bservices;
    g_bservices = sa;
    /* P5a shortcut: pre-created surface whose producer is directly
     * reachable as service "skernel.producer", so a real libgui
     * client can construct android::Surface on it without the
     * SurfaceComposerClient/BLAST transaction path yet. */
    struct vsurf *v = calloc(1, sizeof(*v));
    snprintf(v->name, sizeof(v->name), "libgui");
    v->w = 720; v->h = 1280; v->format = 1; /* RGBA_8888 */
    struct bnode *handle = virt_node_new(VIRT_HANDLE);
    struct bnode *gbp = virt_node_new(VIRT_GBP);
    v->handle_node = handle->id;
    v->producer_node = gbp->id;
    for (int i = 0; i < 4; i++) v->slots[i].memfd = -1;
    v->next = g_vsurfs;
    g_vsurfs = v;
    /* P6: bootanimation wait_for_audio_policy polls
     * checkService("media.audio_policy") until timeout; a dummy
     * ok-reply node lets it proceed to draw immediately. */
    struct bnode *dummy = virt_node_new(VIRT_DUMMY);
    struct bservice *a = calloc(1, sizeof(*a));
    snprintf(a->name, sizeof(a->name), "media.audio_policy");
    a->node = dummy->id;
    a->next = g_bservices;
    g_bservices = a;
    /* fix84: PlatformCompat -> CompatConfig.create ->
     * ApexManager.getActiveApexInfos -> waitForApexService()
     * blocks forever on ServiceManager.waitForService(
     * "apexservice") (no apexd guest; device log44 main thread
     * stuck, stats gave up NULL). Supervisor answers IApexService
     * getActivePackages/getAllPackages with the APEX dirs really
     * present in rootfs (/apex/com.android.{art,i18n,runtime,
     * tzdata}); running real apexd needs loop mounts + /data/apex
     * state we do not have, and a guest Java stub process would
     * need its own zygote-less app_process + registration race
     * before system_server. Empty list would also unblock
     * CompatConfig but lie about com.android.art etc. that PM
     * later expects active. */
    struct bnode *apex = virt_node_new(VIRT_APEX);
    struct bservice *ax = calloc(1, sizeof(*ax));
    snprintf(ax->name, sizeof(ax->name), "apexservice");
    ax->node = apex->id;
    ax->next = g_bservices;
    g_bservices = ax;
    struct bservice *p = calloc(1, sizeof(*p));
    snprintf(p->name, sizeof(p->name), "skernel.producer");
    p->node = gbp->id;
    p->next = g_bservices;
    g_bservices = p;
    fprintf(g_log, "  binder: virtual SurfaceFlinger registered "
            "(supervisor ISurfaceComposer subset, P4b); "
            "skernel.producer surface '%s' %ux%u (P5a)\n",
            v->name, v->w, v->h);
}

static void virt_write_frame(struct vsurf *v, struct vsurf_slot *slot) {
    if (!g_frame_file || !slot->map) return;
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s.tmp", g_frame_file);
    FILE *f = fopen(tmp, "wb");
    if (!f) {
        fprintf(g_log, "  sf: frame file %s: %s\n", tmp,
                strerror(errno));
        return;
    }
    uint32_t hdr[5] = { 0x534b4652U /*'SKFR'*/, v->w, v->h, v->w,
                        ++g_frame_seq };
    fwrite(hdr, 4, 5, f);
    fwrite(slot->map, 1, (size_t)v->w * v->h * 4, f);
    fclose(f);
    rename(tmp, g_frame_file);
    fprintf(g_log, "  sf: frame #%u %ux%u from surface '%s' -> %s\n",
            g_frame_seq, v->w, v->h, v->name, g_frame_file);
}

static void parcel_wr_queue_output(struct parcel_wr *w, struct vsurf *v,
                                   uint32_t pending) {
    /* QueueBufferOutput flattenable, exact guest libgui shape
     * (fix10): len=61, fdCount=0, then u32 width/height/
     * transformHint/numPendingBuffers, u64 nextFrameNumber,
     * u8 bufferReplaced, u32 maxBufferCount, empty
     * FrameEventHistoryDelta (28B zero), i32 result. Parcel
     * write(Flattenable) pads the payload to a 4-byte boundary
     * before the caller's trailing status i32. */
    static const unsigned char delta[28] = { 0 };
    unsigned char replaced = 0;
    parcel_wr_i32(w, 61);
    parcel_wr_i32(w, 0); /* fdCount */
    parcel_wr_i32(w, (int32_t)v->w);
    parcel_wr_i32(w, (int32_t)v->h);
    parcel_wr_i32(w, 0); /* transformHint */
    parcel_wr_i32(w, (int32_t)pending);
    parcel_wr_i64(w, (int64_t)(v->frames + 1)); /* nextFrameNumber */
    parcel_wr_bytes(w, &replaced, 1); /* bufferReplaced: 1 byte */
    parcel_wr_i32(w, 4); /* maxBufferCount */
    parcel_wr_bytes(w, delta, sizeof(delta)); /* frameTimestamps */
    parcel_wr_i32(w, 0); /* result */
    while (w->size % 4) parcel_wr_bytes(w, &replaced, 1); /* pad */
}

/* --- P6: real BLAST client (bootanimation) support ---
 * Shapes proved by guest libgui disassembly (SM-S911B):
 *  - gui ISurfaceComposer getDynamicDisplayInfoFromId=13 /
 *    FromToken=14 reply DynamicDisplayInfo parcelable (i32 size
 *    header); getActiveDisplayMode needs a mode whose id equals
 *    activeDisplayModeId or SCC returns -2.
 *  - Transaction::apply -> ui ISurfaceComposer code 8
 *    setTransactionState (token discriminates from gui code 8
 *    getSupportedFrameTimestamps): FrameTimelineInfo parcelable,
 *    u32 layerCount + layer_state_t writes, u32 displayCount +
 *    DisplayState writes, flags, applyToken, ... (tail skipped).
 *  - layer_state_t write order and BufferData layout per audit;
 *    GraphicBuffer flattenable GB01 words + fd objects.
 * Buffers may arrive once with a cachedBufferId and later as
 * hasBuffer=false references (cacheBuffers), so cache by id. */
#define SF_DISPLAY_W 1080
#define SF_DISPLAY_H 2340

static void parcel_wr_f32(struct parcel_wr *w, float v) {
    parcel_wr_bytes(w, &v, 4);
}
static void sf_write_dynamic_display_info(struct parcel_wr *w) {
    /* DynamicDisplayInfo as BpSurfaceComposer reads it (guest
     * libgui disassembly, P6 fix3): Status exception is written
     * by the caller, then Parcel::readParcelable consumes a
     * non-null marker (writeParcelable writes i32 1) before
     * DynamicDisplayInfo::readFromParcel. The same marker
     * precedes every nested parcelable field: DisplayMode
     * element, its Size resolution, and HdrCapabilities.
     * fix2 omitted all three markers and used sizes 124/64:
     * the reader took 124 as the marker, then size=1 (modes
     * count) < 4, returned -22; getActiveDisplayMode failed,
     * bootanimation threadLoop ended and doCleanup called
     * kill(getpid(),9) -- the exit137 "killer" was itself.
     * Real sizes: DynamicDisplayInfo 132B, DisplayMode 68B,
     * Size 12B, HdrCapabilities 20B. Bools are i32 in parcel. */
    parcel_wr_i32(w, 1); /* readParcelable non-null marker */
    parcel_wr_i32(w, 132);
    parcel_wr_i32(w, 1); /* supportedDisplayModes count */
    parcel_wr_i32(w, 1); /* element non-null */
    parcel_wr_i32(w, 68); /* DisplayMode size */
    parcel_wr_i32(w, 0); /* mode id */
    parcel_wr_i32(w, 1); /* Size non-null marker */
    parcel_wr_i32(w, 12); /* Size parcelable size */
    parcel_wr_i32(w, SF_DISPLAY_W);
    parcel_wr_i32(w, SF_DISPLAY_H);
    parcel_wr_f32(w, 60.0f); /* peakRefreshRate */
    parcel_wr_f32(w, 60.0f); /* vsyncRate */
    parcel_wr_i32(w, 0); /* supportedHdrTypes count */
    parcel_wr_f32(w, 0.0f);
    parcel_wr_i64(w, 0); /* appVsyncOffset */
    parcel_wr_i64(w, 0); /* presentationDeadline */
    parcel_wr_i64(w, 0); /* sfVsyncOffset */
    parcel_wr_i32(w, 0); /* group */
    parcel_wr_i32(w, 0); /* activeDisplayModeId */
    parcel_wr_f32(w, 60.0f); /* renderFrameRate */
    parcel_wr_i32(w, 0); /* supportedColorModes count */
    parcel_wr_i32(w, 0); /* activeColorMode */
    parcel_wr_i32(w, 1); /* HdrCapabilities non-null marker */
    parcel_wr_i32(w, 20); /* HdrCapabilities size */
    parcel_wr_i32(w, 0); /* supportedHdrTypes count */
    parcel_wr_f32(w, 0.0f); /* maxLuminance */
    parcel_wr_f32(w, 0.0f); /* maxAverageLuminance */
    parcel_wr_f32(w, 0.0f); /* minLuminance */
    parcel_wr_i32(w, 0); /* autoLowLatencyModeSupported bool */
    parcel_wr_i32(w, 0); /* gameContentTypeSupported bool */
    parcel_wr_i32(w, 0); /* preferredWideGamutColorMode */
}

struct sf_cached_buffer {
    uint64_t cached_id;
    int fd; /* supervisor dup of guest memfd */
    uint32_t w, h, stride;
    int32_t format;
    uint64_t buffer_id;
    struct sf_cached_buffer *next;
};
static struct sf_cached_buffer *g_sf_cache;

static int sf_bpp(int32_t format) {
    /* HAL_PIXEL_FORMAT: RGBA_8888=1 RGBX_8888=2 RGB_888=3
     * RGB_565=4 BGRA_8888=5 */
    if (format == 4) return 2;
    if (format == 3) return 3;
    return 4;
}

/* Composite one guest buffer (memfd) to the frame file as RGBA. */
static void sf_present_buffer(int fd, uint32_t w, uint32_t h,
                              uint32_t stride, int32_t format,
                              const char *what) {
    if (!g_frame_file || fd < 0 || !w || !h || w > 4096 || h > 4096)
        return;
    int bpp = sf_bpp(format);
    size_t size = (size_t)stride * h * bpp;
    unsigned char *map = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0);
    if (map == MAP_FAILED) {
        fprintf(g_log, "  sf: present %s mmap %zu: %s\n", what, size,
                strerror(errno));
        return;
    }
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s.tmp", g_frame_file);
    FILE *f = fopen(tmp, "wb");
    if (!f) { munmap(map, size); return; }
    uint32_t hdr[5] = { 0x534b4652U, w, h, w, ++g_frame_seq };
    fwrite(hdr, 4, 5, f);
    if (bpp == 4 && stride == w) {
        fwrite(map, 1, (size_t)w * h * 4, f);
    } else {
        unsigned char *row = malloc((size_t)w * 4);
        for (uint32_t y = 0; y < h; y++) {
            const unsigned char *src = map + (size_t)y * stride * bpp;
            for (uint32_t x = 0; x < w; x++) {
                unsigned char *dst = row + (size_t)x * 4;
                if (format == 4) { /* RGB_565 */
                    uint16_t v;
                    memcpy(&v, src + (size_t)x * 2, 2);
                    dst[0] = (unsigned char)(((v >> 11) & 31) * 255 / 31);
                    dst[1] = (unsigned char)(((v >> 5) & 63) * 255 / 63);
                    dst[2] = (unsigned char)((v & 31) * 255 / 31);
                    dst[3] = 255;
                } else if (format == 5) { /* BGRA -> RGBA */
                    dst[0] = src[x * 4 + 2]; dst[1] = src[x * 4 + 1];
                    dst[2] = src[x * 4 + 0]; dst[3] = src[x * 4 + 3];
                } else if (bpp == 3) {
                    dst[0] = src[x * 3]; dst[1] = src[x * 3 + 1];
                    dst[2] = src[x * 3 + 2]; dst[3] = 255;
                } else {
                    memcpy(dst, src + (size_t)x * 4, 4);
                }
            }
            fwrite(row, 1, (size_t)w * 4, f);
        }
        free(row);
    }
    fclose(f);
    rename(tmp, g_frame_file);
    munmap(map, size);
    fprintf(g_log, "  sf: frame #%u %ux%u fmt=%d from %s -> %s\n",
            g_frame_seq, w, h, format, what, g_frame_file);
    fprintf(stderr, "sf: frame #%u %ux%u fmt=%d from %s\n",
            g_frame_seq, w, h, format, what);
}

/* --- layer_state_t skipping helpers (audit-proved order) --- */
static void rd_skip(struct parcel_rd *r, size_t n) {
    r->pos += n;
    if (r->pos > r->size) r->pos = r->size;
}
/* strongBinder: flat object 24B + stability i32. Returns node for
 * guest binders (BINDER type) or NULL. */
static struct bnode *rd_binder(struct parcel_rd *r, pid_t from_tgid) {
    struct flat_binder_object o;
    memset(&o, 0, sizeof(o));
    if (r->pos + sizeof(o) <= r->size)
        memcpy(&o, r->data + r->pos, sizeof(o));
    rd_skip(r, sizeof(o) + 4);
    if ((o.type == BINDER_TYPE_BINDER ||
         o.type == BINDER_TYPE_WEAK_BINDER) && o.u.binder)
        return bnode_get(from_tgid, 0, o.u.binder, o.cookie, o.flags);
    if (o.type == BINDER_TYPE_HANDLE ||
        o.type == BINDER_TYPE_WEAK_HANDLE) {
        struct bproc *from = bproc_get(from_tgid, 0, 0);
        struct bhandle *h = from ? bhandle_lookup(from, o.u.handle)
                                 : NULL;
        return h ? bnode_by_id(h->node) : NULL;
    }
    return NULL;
}
static void rd_flattenable_skip(struct parcel_rd *r) {
    int32_t len = parcel_rd_i32(r);
    int32_t fds = parcel_rd_i32(r);
    if (len < 0) len = 0;
    rd_skip(r, ((size_t)len + 3) & ~(size_t)3);
    if (fds > 0) rd_skip(r, (size_t)fds * 24);
}
/* AIDL-generated Parcelable only (e.g. TrustedPresentation-
 * Thresholds): writeParcelable marker, then i32 size covering
 * the size word itself + payload. Legacy android::Parcelable
 * (LayerMetadata, BufferData, CallbackId, TrustedPresentation-
 * Listener) is marker + payload with NO size word; using this
 * skip for those desyncs layer_state (P6 fix7/fix8). */
static void rd_parcelable_skip(struct parcel_rd *r) {
    int32_t marker = parcel_rd_i32(r);
    if (!marker) return;
    size_t start = r->pos;
    int32_t size = parcel_rd_i32(r);
    if (size >= 4) {
        r->pos = start + (size_t)size;
        if (r->pos > r->size) r->pos = r->size;
    }
}
/* gui::LayerMetadata legacy Parcelable: marker, i32 count, then
 * per entry u32 key + writeByteVector (i32 len + padded bytes).
 * BLAST sets key 7 to an int64, so the device parcel carries
 * 4+4+4+4+8=24B here. P6 fix8: rd_parcelable_skip read count=1
 * as a size and consumed only 8B, underconsuming by 16B; the
 * listeners vector was then read 16B early, its CallbackIds
 * were never captured, and onTransactionCompleted was never
 * sent -- BLAST stalled after the third presented frame. */
static void rd_layer_metadata_skip(struct parcel_rd *r) {
    int32_t marker = parcel_rd_i32(r);
    if (!marker) return;
    int32_t count = parcel_rd_i32(r);
    for (int32_t i = 0; i < count && i < 1024; i++) {
        (void)parcel_rd_i32(r); /* key */
        int32_t len = parcel_rd_i32(r);
        if (len > 0) rd_skip(r, ((size_t)len + 3) & ~(size_t)3);
    }
}

/* P6 fix5, proved by guest layer_state_t::write disassembly:
 * Region/HdrMetadata are written by local helpers as
 * writeInt32(flattenedSize)+writeInplace(size): NO fdCount word
 * (unlike Parcel::write(Flattenable) for GraphicBuffer/Fence).
 * fix4 used rd_flattenable_skip there, overconsuming 4B+ each. */
static void rd_region_skip(struct parcel_rd *r) {
    int32_t len = parcel_rd_i32(r);
    if (len > 0) rd_skip(r, ((size_t)len + 3) & ~(size_t)3);
}
static void rd_string16_skip(struct parcel_rd *r) {
    int32_t len = parcel_rd_i32(r);
    if (len >= 0)
        rd_skip(r, (((size_t)(len + 1) * 2) + 3) & ~(size_t)3);
}
/* gui::WindowInfo::writeToParcel is called DIRECTLY (no
 * writeParcelable marker/size). Empty name writes only i32 0.
 * Non-empty: i32 1, token binder, i64 id, i32, name utf8-as-utf16,
 * i32x8, floatx11 (transform), i32x3, name2, i32x2,
 * InputApplicationInfo (size header covering size word + binder +
 * name + i64), Region, Region, bool, binder, binder, binder.
 * Sequence from guest disassembly 0x14e8d4. */
static void rd_windowinfo_skip(struct parcel_rd *r, pid_t from) {
    int32_t present = parcel_rd_i32(r);
    if (!present) return;
    (void)rd_binder(r, from);
    (void)parcel_rd_i64(r);
    (void)parcel_rd_i32(r);
    rd_string16_skip(r);
    rd_skip(r, 8 * 4 + 11 * 4 + 3 * 4);
    rd_string16_skip(r);
    rd_skip(r, 2 * 4);
    size_t start = r->pos;
    int32_t size = parcel_rd_i32(r); /* InputApplicationInfo */
    if (size >= 4) {
        r->pos = start + (size_t)size;
        if (r->pos > r->size) r->pos = r->size;
    }
    rd_region_skip(r);
    rd_region_skip(r);
    (void)parcel_rd_i32(r); /* bool */
    (void)rd_binder(r, from);
    (void)rd_binder(r, from);
    (void)rd_binder(r, from);
}
/* Transaction-completed callbacks seen in a layer_state.
 * BLAST registers two CallbackIds per apply() (committed +
 * completed); echoing all of them in code 1 keeps its pending-
 * transaction bookkeeping moving. Release itself is the
 * separate code 2 path below. P6 fix8: the old code kept only
 * the last id, and (because the metadata skip desynced the
 * parse) in practice captured none on device. */
#define SF_MAX_CALLBACKS 8
static struct bnode *g_sf_cb_listener;
static int64_t g_sf_cb_ids[SF_MAX_CALLBACKS];
static int32_t g_sf_cb_types[SF_MAX_CALLBACKS];
static int g_sf_cb_count;

static void rd_callback_vector_skip(struct parcel_rd *r, pid_t from) {
    /* listeners: writeVectorSize count x { strongBinder;
     * writeParcelableVector callbackIds: count x writeParcelable
     * CallbackId { marker, i64 id, i32 type } }.
     * P6 fix7: legacy Parcelable has NO size word (guest libgui
     * CallbackId::writeToParcel writes id+type only; the size
     * word exists only in AIDL-generated parcelables). Reading a
     * size here shifted id/type and completed never matched. */
    int32_t count = parcel_rd_i32(r);
    for (int32_t i = 0; i < count && i < 1024; i++) {
        struct bnode *listener = rd_binder(r, from);
        int32_t n = parcel_rd_i32(r);
        for (int32_t j = 0; j < n && j < 1024; j++) {
            (void)parcel_rd_i32(r); /* parcelable marker */
            int64_t id = parcel_rd_i64(r);
            int32_t type = parcel_rd_i32(r);
            if (listener && g_sf_cb_count < SF_MAX_CALLBACKS) {
                g_sf_cb_listener = listener;
                g_sf_cb_ids[g_sf_cb_count] = id;
                g_sf_cb_types[g_sf_cb_count] = type;
                g_sf_cb_count++;
            }
        }
    }
}
static void rd_nullable_surfacecontrol_skip(struct parcel_rd *r,
                                            pid_t from) {
    int32_t has = parcel_rd_i32(r);
    if (!has) return;
    (void)rd_binder(r, from); /* client */
    (void)rd_binder(r, from); /* handle */
    (void)parcel_rd_i32(r); /* layerId */
    rd_string16_skip(r); /* name (SurfaceControl::writeToParcel) */
    rd_skip(r, 16); /* transformHint, w, h, format */
}

/* Supervisor-originated one-way transaction to a guest listener.
 * Descriptor proved by guest libgui disassembly: despite the C++
 * class name ITransactionCompletedListener, the wire descriptor is
 * android.gui.ITransactionComposerListener (40 UTF-16 chars; the
 * "...CompletedListener" string does not exist in the binary).
 * Bn onTransact checkInterface()s this token and never reads a
 * reply; Bp sends both code 1 and code 2 TF_ONE_WAY. */
static void sf_send_listener_txn(int nfd, struct bnode *listener,
                                 uint32_t code, struct parcel_wr *w) {
    if (!listener || !listener->alive || listener->virt) {
        free(w->data);
        return;
    }
    struct bproc *owner = bproc_get(listener->owner, 0, 0);
    if (!owner || !owner->alive) {
        free(w->data);
        return;
    }
    struct btxn *ct = calloc(1, sizeof(*ct));
    ct->id = g_next_txn_id++;
    ct->domain = 0;
    ct->from_tgid = 0;
    ct->to_tgid = listener->owner;
    ct->node = listener->id;
    ct->target_ptr = listener->ptr;
    ct->target_cookie = listener->cookie;
    ct->code = code;
    ct->flags = TF_ONE_WAY;
    ct->pre_transformed = 1;
    ct->data = w->data;
    ct->data_size = w->size;
    ct->offsets_size = w->noffsets * sizeof(uint64_t);
    ct->offsets = malloc(ct->offsets_size ? ct->offsets_size : 8);
    memcpy(ct->offsets, w->offsets, ct->offsets_size);
    bproc_queue_txn(owner, ct);
    binder_try_deliver(nfd, owner);
}

static void sf_listener_token(struct parcel_wr *w) {
    parcel_wr_i32(w, (int32_t)0x80000000);
    parcel_wr_i32(w, -1); /* workSourceUid */
    parcel_wr_i32(w, 0x53595354); /* 'SYST' */
    parcel_wr_string16(w, "android.gui.ITransactionComposerListener");
}

/* onReleaseBuffer (code 2): token, writeParcelable header i32 1,
 * ReleaseCallbackId {u64 bufferId, u64 framenumber} (no size
 * header), empty Fence flattenable {len=4, fdCount=0, hasFd=0},
 * u32 transformHint. This is what returns the BLAST slot to the
 * producer; without it dequeue stalls once slots are exhausted. */
static void sf_send_release(int nfd, struct bnode *listener,
                            uint64_t buffer_id, uint64_t frame_number) {
    struct parcel_wr w = { 0 };
    sf_listener_token(&w);
    parcel_wr_i32(&w, 1); /* writeParcelable marker */
    /* P6 fix7: NO size word. Guest ReleaseCallbackId::
     * readFromParcel reads bufferId+framenumber immediately;
     * the old size=20 became bufferId low dword, so
     * popReleaseBufferCallbackLocked never matched and BLAST
     * stalled after 3 frames (triple buffering). */
    parcel_wr_i64(&w, (int64_t)buffer_id);
    parcel_wr_i64(&w, (int64_t)frame_number);
    parcel_wr_i32(&w, 4); /* Fence flattenedSize */
    parcel_wr_i32(&w, 0); /* Fence fdCount */
    parcel_wr_i32(&w, 0); /* hasFenceFd */
    parcel_wr_i32(&w, 0); /* transformHint */
    fprintf(g_log, "  sf: release bufferId=%llu frame=%llu -> "
            "listener owner %d\n",
            (unsigned long long)buffer_id,
            (unsigned long long)frame_number,
            listener ? listener->owner : -1);
    fprintf(stderr, "sf: release bufferId=%llu frame=%llu -> "
            "listener owner %d\n",
            (unsigned long long)buffer_id,
            (unsigned long long)frame_number,
            listener ? listener->owner : -1);
    sf_send_listener_txn(nfd, listener, 2, &w);
}

/* onTransactionCompleted (code 1) with one TransactionStats
 * echoing the registered CallbackId. Parcel (after token):
 * ListenerStats header, count=1, TransactionStats header,
 * callbackIdCount=1, CallbackId header, i64 id, i32 type,
 * i64 latchTime, hasPresentFence=false, surfaceStatsCount=0.
 * Not needed for buffer release (code 2), but BLAST expects the
 * completed callback for its pending-transaction accounting. */
static void sf_send_transaction_completed(int nfd) {
    if (!g_sf_cb_count) return;
    struct bnode *listener = g_sf_cb_listener;
    int64_t ids[SF_MAX_CALLBACKS];
    int32_t types[SF_MAX_CALLBACKS];
    int count = g_sf_cb_count;
    memcpy(ids, g_sf_cb_ids, sizeof(ids));
    memcpy(types, g_sf_cb_types, sizeof(types));
    g_sf_cb_count = 0;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t latch = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
    struct parcel_wr w = { 0 };
    sf_listener_token(&w);
    /* P6 fix7: legacy Parcelables have no size words (guest
     * ListenerStats/TransactionStats/CallbackId writeToParcel).
     * The old 60/48/16 sizes were read as counts/ids, so
     * onTransactionCompleted never fired the BLAST callback. */
    parcel_wr_i32(&w, 1); /* ListenerStats marker */
    parcel_wr_i32(&w, 1); /* transactionStatsCount */
    parcel_wr_i32(&w, 1); /* TransactionStats marker */
    parcel_wr_i32(&w, count); /* callbackIdCount */
    for (int i = 0; i < count; i++) {
        parcel_wr_i32(&w, 1); /* CallbackId marker */
        parcel_wr_i64(&w, ids[i]);
        parcel_wr_i32(&w, types[i]);
    }
    parcel_wr_i64(&w, latch);
    parcel_wr_i32(&w, 0); /* hasPresentFence */
    parcel_wr_i32(&w, 0); /* surfaceStatsCount */
    fprintf(g_log, "  sf: transactionCompleted callbacks=%d "
            "firstId=%lld firstType=%d -> listener owner %d\n",
            count, (long long)ids[0], types[0],
            listener ? listener->owner : -1);
    fprintf(stderr, "sf: transactionCompleted callbacks=%d "
            "firstId=%lld firstType=%d -> listener owner %d\n",
            count, (long long)ids[0], types[0],
            listener ? listener->owner : -1);
    sf_send_listener_txn(nfd, listener, 1, &w);
}

/* BufferData parcelable (writeParcelable marker, NO size, then):
 * i32 flags, bool hasBuffer + GraphicBuffer flattenable,
 * bool hasFence + Fence flattenable, u64 frameNumber,
 * releaseBufferListener binder, releaseBufferEndpoint binder,
 * cachedBuffer token binder, u64 cachedBuffer.id, bool hasBarrier,
 * u64 barrierFrameNumber, u32 producerId. Order proved against
 * guest libgui BufferData::writeToParcel shape (A14 Samsung). */
static void sf_parse_buffer_data(int nfd, struct parcel_rd *r,
                                 struct bproc *from) {
    (void)parcel_rd_i32(r); /* parcelable marker (no size: fix7) */
    int32_t flags = parcel_rd_i32(r);
    int32_t has_buffer = parcel_rd_i32(r);
    struct sf_cached_buffer *cb = NULL;
    uint64_t gb_id = 0;
    if (has_buffer) {
        size_t start = r->pos;
        int32_t len = parcel_rd_i32(r);
        int32_t fds = parcel_rd_i32(r);
        const int32_t *gb = NULL;
        if (len >= 52 && r->pos + (size_t)len <= r->size)
            gb = (const int32_t *)(r->data + r->pos);
        int guest_fd = -1;
        size_t fd_off = r->pos + (((size_t)(len > 0 ? len : 0) + 3) &
                                  ~(size_t)3);
        if (fds > 0 && fd_off + 24 <= r->size) {
            struct binder_fd_object fo;
            memcpy(&fo, r->data + fd_off, sizeof(fo));
            if (fo.type == BINDER_TYPE_FD) guest_fd = (int)fo.fd;
        }
        if (gb && gb[0] == 0x47423031 /*GB01*/) {
            gb_id = ((uint64_t)(uint32_t)gb[7] << 32) |
                    (uint32_t)gb[8]; /* id hi/lo dwords */
            for (struct sf_cached_buffer *c = g_sf_cache; c; c = c->next)
                if (c->cached_id == gb_id) cb = c;
            if (!cb) {
                cb = calloc(1, sizeof(*cb));
                cb->cached_id = gb_id;
                cb->fd = -1;
                cb->next = g_sf_cache;
                g_sf_cache = cb;
            }
            cb->w = (uint32_t)gb[1];
            cb->h = (uint32_t)gb[2];
            cb->stride = (uint32_t)gb[3];
            cb->format = gb[4];
            cb->buffer_id = gb_id;
            if (guest_fd >= 0) {
                int sfd = pidfd_getfd_from(from->tgid, guest_fd);
                if (sfd >= 0) {
                    if (cb->fd >= 0) close(cb->fd);
                    cb->fd = sfd;
                } else {
                    fprintf(g_log, "  sf: buffer fd %d getfd: %s\n",
                            guest_fd, strerror(-sfd));
                }
            }
            fprintf(g_log, "  sf: bufferData flags=%d %ux%u "
                    "stride=%u fmt=%d bufferId=%llu guestFd=%d\n",
                    flags, cb->w, cb->h, cb->stride, cb->format,
                    (unsigned long long)gb_id, guest_fd);
            fprintf(stderr, "sf: bufferData %ux%u fmt=%d "
                    "bufferId=%llu\n", cb->w, cb->h, cb->format,
                    (unsigned long long)gb_id);
        } else {
            fprintf(g_log, "  sf: bufferData len=%d fds=%d "
                    "not GB01\n", len, fds);
        }
        r->pos = start;
        rd_flattenable_skip(r);
    }
    int32_t has_fence = parcel_rd_i32(r);
    if (has_fence) rd_flattenable_skip(r);
    uint64_t frame_number = (uint64_t)parcel_rd_i64(r);
    struct bnode *listener = rd_binder(r, from->tgid);
    (void)rd_binder(r, from->tgid); /* releaseBufferEndpoint */
    (void)rd_binder(r, from->tgid); /* cachedBuffer token */
    uint64_t cached_id = (uint64_t)parcel_rd_i64(r);
    int32_t has_barrier = parcel_rd_i32(r);
    uint64_t barrier_frame = (uint64_t)parcel_rd_i64(r);
    uint32_t producer_id = (uint32_t)parcel_rd_i32(r);
    if (!cb && cached_id) {
        for (struct sf_cached_buffer *c = g_sf_cache; c; c = c->next)
            if (c->cached_id == cached_id) cb = c;
    }
    fprintf(g_log, "  sf: bufferData frame=%llu listener=%s "
            "cachedId=%llu barrier=%d/%llu producer=%u cached=%s\n",
            (unsigned long long)frame_number,
            listener ? "yes" : "null",
            (unsigned long long)cached_id, has_barrier,
            (unsigned long long)barrier_frame, producer_id,
            cb ? "yes" : "no");
    if (cb && cb->fd >= 0)
        sf_present_buffer(cb->fd, cb->w, cb->h, cb->stride,
                          cb->format, "blast");
    if (listener)
        sf_send_release(nfd, listener,
                        cb ? cb->buffer_id : cached_id,
                        frame_number);
}

/* layer_state_t::write order (guest Samsung A14 libgui; border/
 * dimming/cachingHint present in this build, no reparent field):
 * surface, layerId, what, x, y, z, layerStack, flags, mask,
 * matrix22, crop, relative, parent, color f32x4, WindowInfo
 * parcelable, transparentRegion flattenable, bufferTransform,
 * transformToDisplayInverse, borderEnabled, borderWidth,
 * borderColor f32x4, dataspace, hdrMetadata flattenable,
 * surfaceDamage flattenable, api, sideband bool[+native handle],
 * colorTransform 16f, cornerRadius, backgroundBlurRadius,
 * metadata parcelable, bgColor f32x4, bgColorDataspace,
 * colorSpaceAgnostic, listeners, shadowRadius,
 * frameRateSelectionPriority, frameRate, frameRateCompatibility,
 * changeFrameRateStrategy, defaultFrameRateCompatibility,
 * frameRateCategory, frameRateCategorySmoothSwitchOnly,
 * frameRateSelectionStrategy, fixedTransformHint, autoRefresh,
 * dimmingEnabled, blurRegions, stretchEffect flattenable,
 * bufferCrop, destinationFrame, isTrustedOverlay, dropInputMode,
 * hasBufferData bool [+BufferData parcelable],
 * trustedPresentationThresholds parcelable,
 * trustedPresentationListener parcelable, currentHdrSdrRatio,
 * desiredHdrSdrRatio, cachingHint. Bools/bytes are i32 on wire. */
static void sf_parse_layer_state(int nfd, struct parcel_rd *r,
                                 struct bproc *from) {
    size_t ls_start = r->pos;
    uint32_t surf_type = 0, surf_handle = 0;
    if (r->pos + 12 <= r->size) {
        memcpy(&surf_type, r->data + r->pos, 4);
        memcpy(&surf_handle, r->data + r->pos + 8, 4);
    }
    struct bnode *handle = rd_binder(r, from->tgid);
    int32_t layer_id = parcel_rd_i32(r);
    uint64_t what = (uint64_t)parcel_rd_i64(r);
    rd_skip(r, 24); /* x y z layerStack flags mask */
    rd_skip(r, 16); /* matrix22 */
    rd_skip(r, 16); /* crop Rect */
    rd_nullable_surfacecontrol_skip(r, from->tgid); /* relative */
    rd_nullable_surfacecontrol_skip(r, from->tgid); /* parent */
    rd_skip(r, 16); /* color f32 x4 */
    { /* writeFloatVector: count + floats (fix5: was missing) */
        int32_t n = parcel_rd_i32(r);
        if (n > 0 && n < 1024) rd_skip(r, (size_t)n * 4);
    }
    rd_skip(r, 24); /* FloatRect-like 6 floats (fix5: was missing) */
    rd_windowinfo_skip(r, from->tgid);
    rd_region_skip(r); /* transparentRegion: len+payload, no fdCount */
    uint32_t transform = (uint32_t)parcel_rd_i32(r);
    rd_skip(r, 4 + 4 + 4 + 16);
    /* transformToDisplayInverse, borderEnabled, borderWidth,
     * borderColor f32x4 */
    uint32_t dataspace = (uint32_t)parcel_rd_i32(r);
    rd_region_skip(r); /* hdrMetadata: len+payload, no fdCount */
    rd_region_skip(r); /* surfaceDamageRegion */
    int32_t api = parcel_rd_i32(r);
    int32_t has_sideband = parcel_rd_i32(r);
    if (has_sideband) {
        (void)parcel_rd_i32(r); /* native_handle version */
        int32_t nf = parcel_rd_i32(r);
        int32_t ni = parcel_rd_i32(r);
        rd_skip(r, (size_t)(nf + ni > 0 ? nf + ni : 0) * 4);
        if (nf > 0) rd_skip(r, (size_t)nf * 24);
    }
    rd_skip(r, 64); /* colorTransform mat4 */
    rd_skip(r, 4 + 4); /* cornerRadius, backgroundBlurRadius */
    rd_layer_metadata_skip(r); /* metadata: legacy, no size */
    rd_skip(r, 16 + 4 + 4); /* bgColor, bgDataspace, agnostic */
    rd_callback_vector_skip(r, from->tgid); /* listeners */
    (void)rd_binder(r, from->tgid); /* extra binder after listeners */
    rd_skip(r, 4 + 4 + 4); /* shadow, priority, frameRate */
    /* Frame-rate tail, guest layer_state_t::write order:
     * writeByte x3, writeUint32, writeBool, writeBool = 24B.
     * P6 fix8: the old 16+8+12=36B skip overconsumed by 12B,
     * so blurRegions/stretch/crops/hasBufferData were all read
     * shifted and BufferData was never seen (device pos=628
     * instead of 696, GB01 only found by the scan fallback). */
    rd_skip(r, 24); /* byte,byte,byte,uint32,bool,bool */
    int32_t blur = parcel_rd_i32(r);
    if (blur > 0 && blur < 1024) rd_skip(r, (size_t)blur * 64); /* u32+5f+4i32+6f */
    rd_skip(r, 40); /* stretchEffect: writeInplace(40), no header */
    rd_skip(r, 16 + 16); /* bufferCrop, destinationFrame */
    rd_skip(r, 4 + 4); /* isTrustedOverlay, dropInputMode */
    int32_t has_buffer_data = parcel_rd_i32(r);
    fprintf(g_log, "  sf: layerState start=%zu surfType=%08x "
            "surfHandle=%u handle=%s layerId=%d "
            "what=%#llx transform=%u dataspace=%u api=%d "
            "bufferData=%d pos=%zu/%zu\n",
            ls_start, surf_type, surf_handle,
            handle ? "yes" : "null", layer_id,
            (unsigned long long)what, transform, dataspace, api,
            has_buffer_data, r->pos, r->size);
    fprintf(stderr, "sf: layerState start=%zu surfType=%08x "
            "surfHandle=%u layerId=%d what=%#llx "
            "bufferData=%d pos=%zu/%zu\n", ls_start, surf_type,
            surf_handle, layer_id,
            (unsigned long long)what, has_buffer_data,
            r->pos, r->size);
    if (has_buffer_data) sf_parse_buffer_data(nfd, r, from);
    rd_parcelable_skip(r); /* trustedPresentationThresholds:
                            * AIDL parcelable, marker+size16 */
    /* TrustedPresentationListener legacy Parcelable: marker,
     * strongBinder, i32 id -- no size word (guest
     * TrustedPresentationListener::writeToParcel). */
    if (parcel_rd_i32(r)) {
        (void)rd_binder(r, from->tgid);
        (void)parcel_rd_i32(r);
    }
    rd_skip(r, 4 + 4 + 4); /* hdr ratios, cachingHint */
}


/* P6 fix6 fallback: if the layer_state parse presented nothing
 * (fix4/fix5 device photos: handle=null what=0 bufferData=0, pos
 * clamped at parcel end), locate the GraphicBuffer by its GB01
 * magic inside the parcel and parse the BufferData tail from
 * there (hasFence/fence/frameNumber/releaseListener), which is
 * layout-stable regardless of where layer_state desynced.
 * Presents the RGB565 memfd and sends the BLAST release so the
 * queue keeps moving. */
static void sf_scan_gb01(int nfd, struct parcel_rd *r,
                         struct bproc *from) {
    for (size_t off = 0; off + 92 <= r->size; off += 4) {
        const int32_t *gb = (const int32_t *)(r->data + off);
        if (gb[0] != 0x47423031 /*GB01*/) continue;
        uint32_t w = (uint32_t)gb[1], h = (uint32_t)gb[2];
        uint32_t stride = (uint32_t)gb[3];
        int32_t format = gb[4];
        if (!w || !h || w > 8192 || h > 8192 || stride < w ||
            stride > 8192)
            continue;
        /* flattenable header (len,fds) precedes GB01 */
        int32_t len = 0, fds = 0;
        if (off >= 8) {
            memcpy(&len, r->data + off - 8, 4);
            memcpy(&fds, r->data + off - 4, 4);
        }
        size_t fd_off = off + (((size_t)(len > 0 ? len : 92) + 3) &
                               ~(size_t)3);
        int guest_fd = -1;
        if (fds > 0 && fd_off + 24 <= r->size) {
            struct binder_fd_object fo;
            memcpy(&fo, r->data + fd_off, sizeof(fo));
            if (fo.type == BINDER_TYPE_FD) guest_fd = (int)fo.fd;
        }
        uint64_t gb_id = ((uint64_t)(uint32_t)gb[7] << 32) |
                         (uint32_t)gb[8];
        struct parcel_rd t = { r->data, r->size,
                               fd_off + (fds > 0 ? 24 : 0) };
        int32_t has_fence = parcel_rd_i32(&t);
        if (has_fence) rd_flattenable_skip(&t);
        uint64_t frame_number = (uint64_t)parcel_rd_i64(&t);
        struct bnode *listener = rd_binder(&t, from->tgid);
        fprintf(g_log, "  sf: bufferData-scan gb01@%zu %ux%u "
                "stride=%u fmt=%d bufferId=%llu guestFd=%d "
                "frame=%llu listener=%s\n",
                off, w, h, stride, format,
                (unsigned long long)gb_id, guest_fd,
                (unsigned long long)frame_number,
                listener ? "yes" : "null");
        fprintf(stderr, "sf: bufferData-scan gb01@%zu %ux%u "
                "fmt=%d frame=%llu listener=%s\n",
                off, w, h, format,
                (unsigned long long)frame_number,
                listener ? "yes" : "null");
        if (guest_fd >= 0) {
            int sfd = pidfd_getfd_from(from->tgid, guest_fd);
            if (sfd >= 0) {
                sf_present_buffer(sfd, w, h, stride, format,
                                  "blast-scan");
                close(sfd);
            }
        }
        if (listener)
            sf_send_release(nfd, listener, gb_id, frame_number);
        return;
    }
    fprintf(g_log, "  sf: bufferData-scan no GB01 in parcel\n");
    fprintf(stderr, "sf: bufferData-scan no GB01\n");
}

static void sf_set_transaction_state(int nfd, struct parcel_rd *r,
                                     struct bproc *from,
                                     struct btxn *txn) {
    /* P6 fix5 lean dump: binder object offsets/types + first words,
     * so a desync is visible in one DIAG photo. */
    {
        char line[512]; int off = 0;
        off += snprintf(line + off, sizeof(line) - off,
                        "sf: txnDump size=%zu start=%zu objs=[",
                        r->size, r->pos);
        for (size_t i = 0; i < txn->offsets_size / 8 && i < 24; i++) {
            uint64_t o = txn->offsets[i];
            uint32_t type = 0, handle = 0;
            if (o + 8 <= r->size) {
                memcpy(&type, r->data + o, 4);
                memcpy(&handle, r->data + o + 8, 4);
            }
            off += snprintf(line + off, sizeof(line) - off,
                            "%s%llu:%08x/%u", i ? " " : "",
                            (unsigned long long)o, type, handle);
            if (off > (int)sizeof(line) - 32) break;
        }
        snprintf(line + off, sizeof(line) - off, "]");
        fprintf(g_log, "  %s\n", line);
        fprintf(stderr, "%s\n", line);
        for (size_t base = 0; base < r->size && base < 192;
             base += 32) {
            off = snprintf(line, sizeof(line),
                           "sf: txnDump w@%zu:", base);
            for (size_t k = 0; k < 8 && base + k * 4 + 4 <= r->size;
                 k++) {
                uint32_t w;
                memcpy(&w, r->data + base + k * 4, 4);
                off += snprintf(line + off, sizeof(line) - off,
                                " %08x", w);
            }
            fprintf(g_log, "  %s\n", line);
            fprintf(stderr, "%s\n", line);
        }
    }
    uint32_t seq_before = g_frame_seq;
    g_sf_cb_count = 0;
    g_sf_cb_listener = NULL;
    /* FrameTimelineInfo::writeToParcel is called directly and
     * writes its own size word first (total incl. size word,
     * 28B: size, vsyncId i64, inputEventId i32, i64, bool).
     * P6 fix7: rd_parcelable_skip read size=28 as marker and
     * vsyncId low as size, desyncing layers/layer_state
     * (device: layerState start=84 then start=1112 xN). */
    {
        size_t ft_start = r->pos;
        int32_t ft_size = parcel_rd_i32(r);
        if (ft_size >= 4 && ft_size <= 256)
            r->pos = ft_start + (size_t)ft_size;
        else
            rd_skip(r, 24);
        if (r->pos > r->size) r->pos = r->size;
        fprintf(g_log, "  sf: frameTimeline size=%d pos=%zu\n",
                ft_size, r->pos);
    }
    uint32_t layers = (uint32_t)parcel_rd_i32(r);
    if (layers > 64) {
        fprintf(g_log, "  sf: setTransactionState layers=%u "
                "implausible, scan-only\n", layers);
        fprintf(stderr, "sf: setTransactionState layers=%u "
                "implausible, scan-only\n", layers);
        sf_scan_gb01(nfd, r, from);
        sf_send_transaction_completed(nfd);
        return;
    }
    fprintf(g_log, "  sf: setTransactionState layers=%u from %d\n",
            layers, from->tgid);
    fprintf(stderr, "sf: setTransactionState layers=%u from %d\n",
            layers, from->tgid);
    for (uint32_t i = 0; i < layers && i < 64; i++)
        sf_parse_layer_state(nfd, r, from);
    uint32_t displays = (uint32_t)parcel_rd_i32(r);
    for (uint32_t i = 0; i < displays && i < 16; i++) {
        (void)rd_binder(r, from->tgid); /* token */
        (void)rd_binder(r, from->tgid); /* surface */
        rd_skip(r, 4 * 4 + 16 + 16 + 4 + 4 + 4 + 4);
        /* what flags layerStack orientation viewport frame w h
         * f32 i32 */
    }
    uint32_t flags = (uint32_t)parcel_rd_i32(r);
    fprintf(g_log, "  sf: setTransactionState displays=%u "
            "flags=%#x pos=%zu/%zu\n", displays, flags, r->pos,
            r->size);
    /* tail (applyToken, InputWindowCommands, desiredPresentTime,
     * listenerCallbacks, uncacheBuffers, transactionId, merged)
     * not needed for present/release; skipped. */
    if (g_frame_seq == seq_before) sf_scan_gb01(nfd, r, from);
    sf_send_transaction_completed(nfd);
}

/* Answer a transaction to a supervisor virtual node. Builds the
 * reply parcel (exception header first, AIDL style; IGBP replies
 * carry status as last i32 per BpGraphicBufferProducer, with no
 * exception header -- see per-case code). */
static void binder_virt_txn(int nfd, struct bproc *from,
                            struct bnode *node, struct btxn *txn) {
    struct parcel_rd r = { txn->data, txn->data_size, 0 };
    (void)parcel_rd_i32(&r); (void)parcel_rd_i32(&r);
    (void)parcel_rd_i32(&r);
    char iface[128] = "";
    parcel_rd_string16(&r, iface, sizeof(iface));
    struct parcel_wr w = { 0 };
    int install_fds[4] = { -1, -1, -1, -1 };
    size_t install_offs[4] = { 0, 0, 0, 0 };
    int n_install = 0;
    fprintf(g_log, "  sf: virt kind=%d code=%u iface=%s from %d\n",
            node->virt, txn->code, iface, from->tgid);
    fprintf(stderr, "sf: virt kind=%d code=%u iface=%s from %d\n",
            node->virt, txn->code, iface, from->tgid);
    if (txn->code == PING_TRANSACTION) {
        /* empty reply */
    } else if (txn->code == INTERFACE_TRANSACTION) {
        parcel_wr_string16(&w,
            node->virt == VIRT_SF ? "android.ui.ISurfaceComposer" :
            node->virt == VIRT_SF_CLIENT ?
                "android.gui.ISurfaceComposerClient" :
            node->virt == VIRT_GBP ?
                "android.gui.IGraphicBufferProducer" :
            node->virt == VIRT_APEX ? "android.apex.IApexService" :
                "android.os.IBinder");
    } else if (node->virt == VIRT_APEX) {
        /* IApexService (framework.jar Stub$Proxy codes, fix84):
         * getSessions=4, getActivePackages=7, getAllPackages=8,
         * markBootCompleted=23, markStagedSessionReady=2,
         * markStagedSessionSuccessful=3. Reply: exception i32,
         * then createTypedArray shape (i32 count, per element
         * i32 marker=1 + ApexInfo.readFromParcel fields: i32
         * totalSize, String moduleName/modulePath/
         * preinstalledModulePath, i64 versionCode, String
         * versionName, i32 isFactory/isActive/hasClassPathJars/
         * activeApexChanged). Other codes: exception-only ok
         * reply (void methods; Parcel reads past end yield
         * 0/null for the rest) + log. */
        parcel_wr_i32(&w, 0); /* exception: none */
        if (txn->code == 7 || txn->code == 8) {
            static const struct { const char *name; int jars; }
            apexes[] = {
                { "com.android.art", 1 },
                { "com.android.i18n", 1 },
                { "com.android.runtime", 0 },
                { "com.android.tzdata", 0 },
            };
            parcel_wr_i32(&w, 4);
            for (int i = 0; i < 4; i++) {
                char path[96];
                snprintf(path, sizeof(path), "/apex/%s",
                         apexes[i].name);
                parcel_wr_i32(&w, 1); /* typed-object marker */
                size_t start = w.size;
                parcel_wr_i32(&w, 0); /* totalSize placeholder */
                parcel_wr_string16(&w, apexes[i].name);
                parcel_wr_string16(&w, path);
                parcel_wr_string16(&w, path);
                parcel_wr_i64(&w, 1); /* versionCode */
                parcel_wr_string16(&w, "1");
                parcel_wr_i32(&w, 1); /* isFactory */
                parcel_wr_i32(&w, 1); /* isActive */
                parcel_wr_i32(&w, apexes[i].jars);
                parcel_wr_i32(&w, 0); /* activeApexChanged */
                int32_t total = (int32_t)(w.size - start);
                memcpy(w.data + start, &total, 4);
            }
            fprintf(stderr, "apex: get%sPackages fix88 -> 4 "
                    "rootfs APEX\n",
                    txn->code == 7 ? "Active" : "All");
        } else if (txn->code == 4) {
            parcel_wr_i32(&w, 0); /* getSessions: empty array */
            fprintf(stderr, "apex: getSessions fix88 -> empty\n");
        } else {
            fprintf(stderr, "apex: IApexService code %u fix88 "
                    "ok reply\n", txn->code);
        }
    } else if (node->virt == VIRT_SF &&
               !strcmp(iface, "android.ui.ISurfaceComposer") &&
               txn->code == 8) {
        /* Legacy setTransactionState (BLAST Transaction::apply).
         * One-way from BLAST; reply parcel unused but harmless. */
        sf_set_transaction_state(nfd, &r, from, txn);
        parcel_wr_i32(&w, 0);
    } else if (node->virt == VIRT_SF) {
        parcel_wr_i32(&w, 0); /* exception: none */
        switch (txn->code) {
        case 1: /* bootFinished */
            break;
        case 2: /* createDisplayEventConnection(vsync,event,handle) */
            parcel_wr_binder(&w, NULL, from);
            break;
        case 3: /* createConnection -> ISurfaceComposerClient */
            parcel_wr_binder(&w, virt_node_new(VIRT_SF_CLIENT), from);
            break;
        case 4: /* createDisplay(name,secure,refreshRate) */
            parcel_wr_binder(&w, virt_node_new(VIRT_DISPLAY), from);
            break;
        case 5: /* destroyDisplay */
            break;
        case 6: /* getPhysicalDisplayIds -> long[] {1} */
            parcel_wr_i32(&w, 1);
            parcel_wr_i64(&w, 1);
            break;
        case 7: /* getPhysicalDisplayToken(id) */
            parcel_wr_binder(&w, virt_node_new(VIRT_DISPLAY), from);
            break;
        case 8: /* gui getSupportedFrameTimestamps -> FrameEvent[] */
            parcel_wr_i32(&w, 0);
            break;
        case 9: /* setPowerMode(token, mode) */
            fprintf(g_log, "  sf: setPowerMode accepted\n");
            break;
        case 13: /* getDynamicDisplayInfoFromId */
        case 14: /* getDynamicDisplayInfoFromToken */
            sf_write_dynamic_display_info(&w);
            fprintf(g_log, "  sf: getDynamicDisplayInfo code=%u "
                    "-> %dx%d 60Hz mode0\n", txn->code,
                    SF_DISPLAY_W, SF_DISPLAY_H);
            break;
        default:
            fprintf(g_log, "  sf: ISurfaceComposer code %u "
                    "unhandled, empty ok reply\n", txn->code);
            break;
        }
    } else if (node->virt == VIRT_SF_CLIENT) {
        parcel_wr_i32(&w, 0); /* exception: none */
        if (txn->code == 1) {
            /* createSurface(name, flags, parent, metadata):
             * name is writeUtf8AsUtf16 (String16) in real libgui */
            char name[64] = "";
            parcel_rd_string16(&r, name, sizeof(name));
            int32_t flags = parcel_rd_i32(&r);
            struct vsurf *v = calloc(1, sizeof(*v));
            snprintf(v->name, sizeof(v->name), "%s",
                     name[0] ? name : "skernel-surface");
            v->w = 720; v->h = 1280; v->format = 1; /* RGBA_8888 */
            struct bnode *handle = virt_node_new(VIRT_HANDLE);
            struct bnode *gbp = virt_node_new(VIRT_GBP);
            v->handle_node = handle->id;
            v->producer_node = gbp->id;
            for (int i = 0; i < 4; i++) v->slots[i].memfd = -1;
            v->next = g_vsurfs;
            g_vsurfs = v;
            (void)gbp;
            fprintf(g_log, "  sf: createSurface('%s', flags=%d) -> "
                    "handle layerId=%llu (BLAST client allocates "
                    "its own buffers)\n",
                    v->name, flags,
                    (unsigned long long)handle->id);
            /* CreateSurfaceResult parcelable (real A14 shape,
             * P6): readParcelable marker, i32 size, handle
             * binder, i32 layerId, String16 layerName, i32
             * transformHint. Size = 4 + (24+4) + 4 + string16
             * + 4. Marker added P6 fix3 (same omission as
             * DynamicDisplayInfo; Bp reads Status then
             * readParcelable). */
            {
                size_t name_bytes =
                    ((strlen(v->name) + 1) * 2 + 3) & ~(size_t)3;
                parcel_wr_i32(&w, 1); /* non-null marker */
                parcel_wr_i32(&w, (int32_t)(4 + 28 + 4 + 4 +
                                            name_bytes + 4));
            }
            parcel_wr_binder(&w, handle, from);
            parcel_wr_i32(&w, (int32_t)handle->id);
            parcel_wr_string16(&w, v->name);
            parcel_wr_i32(&w, 0); /* transformHint */
        } else {
            fprintf(g_log, "  sf: ISurfaceComposerClient code %u "
                    "unhandled, empty ok reply\n", txn->code);
        }
    } else if (node->virt == VIRT_GBP) {
        struct vsurf *v = vsurf_by_producer(node->id);
        if (!v) { parcel_wr_i32(&w, -22); goto reply; }
        switch (txn->code) {
        case 1: { /* requestBuffer(slot) */
            int32_t slot = parcel_rd_i32(&r);
            fprintf(g_log, "  sf: requestBuffer slot=%d -> %s\n", slot,
                    (slot >= 0 && slot < 4 &&
                     v->slots[slot].memfd >= 0) ? "GB01+memfd" : "null");
            if (slot < 0 || slot >= 4 || v->slots[slot].memfd < 0) {
                parcel_wr_i32(&w, 0); /* nonNull=false */
                parcel_wr_i32(&w, 0);
                break;
            }
            parcel_wr_i32(&w, 1); /* nonNull */
            /* GraphicBuffer flattenable. Handle ints carry the
             * buffer description for the fake mapper (P5a):
             * {'SKGB', slot, w, h, stride, format, usageLo,
             *  usageHi, idLo, idHi} */
            parcel_wr_i32(&w, 13 * 4 + 10 * 4); /* flattened len */
            parcel_wr_i32(&w, 1); /* fdCount */
            int32_t gb[23] = {
                0x47423031 /*'GB01'*/, (int32_t)v->w, (int32_t)v->h,
                (int32_t)v->w /*stride*/, (int32_t)v->format,
                1 /*layerCount*/, 0x33 /*usage SW read|write*/,
                0, (int32_t)(0x534b0000U + (uint32_t)slot),
                0 /*generation*/, 1 /*numFds*/, 10 /*numInts*/,
                0 /*usage hi*/, 0x534b4742 /*'SKGB'*/, slot,
                (int32_t)v->w, (int32_t)v->h, (int32_t)v->w,
                (int32_t)v->format, 0x33, 0,
                (int32_t)(0x534b0000U + (uint32_t)slot), 0 };
            parcel_wr_bytes(&w, gb, sizeof(gb));
            install_offs[n_install] = w.size;
            install_fds[n_install] = v->slots[slot].memfd;
            parcel_wr_fd(&w, n_install);
            n_install++;
            parcel_wr_i32(&w, 0); /* status */
            break;
        }
        case 2: { /* dequeueBuffer(w,h,format,usage,getTimestamps) */
            uint32_t bw = (uint32_t)parcel_rd_i32(&r);
            uint32_t bh = (uint32_t)parcel_rd_i32(&r);
            int32_t fmt = parcel_rd_i32(&r);
            uint64_t usage = (uint64_t)parcel_rd_i64(&r);
            int32_t get_ts = parcel_rd_i32(&r);
            if (bw && bh && bw <= 4096 && bh <= 4096) {
                v->w = bw; v->h = bh;
                if (fmt) v->format = (uint32_t)fmt;
            }
            int slot = -1;
            for (int i = 0; i < 4; i++)
                if (v->slots[i].state == 0) { slot = i; break; }
            if (slot < 0) { /* all queued/dequeued: recycle oldest */
                slot = 0;
            }
            struct vsurf_slot *sl = &v->slots[slot];
            size_t need = (size_t)v->w * v->h * 4;
            int realloced = 0;
            if (sl->memfd < 0 || sl->size != need) {
                realloced = 1;
                if (sl->map) munmap(sl->map, sl->size);
                if (sl->memfd >= 0) close(sl->memfd);
                sl->memfd = memfd_create("skernel-gralloc",
                                         MFD_CLOEXEC);
                if (sl->memfd < 0 || ftruncate(sl->memfd, need) < 0) {
                    /* Bp reads fence/age/[delta] even for slot=-1 */
                    parcel_wr_i32(&w, -1);
                    parcel_wr_i32(&w, 4); /* fence flattenedLen */
                    parcel_wr_i32(&w, 0); /* fence fdCount */
                    parcel_wr_i32(&w, 0); /* fence hasFd=false */
                    parcel_wr_i64(&w, 0); /* bufferAge */
                    if (get_ts) {
                        static const uint8_t delta[28] = { 0 };
                        parcel_wr_i32(&w, 28);
                        parcel_wr_i32(&w, 0);
                        parcel_wr_bytes(&w, delta, sizeof(delta));
                    }
                    parcel_wr_i32(&w, -12);
                    break;
                }
                sl->size = need;
                sl->map = mmap(NULL, need, PROT_READ | PROT_WRITE,
                               MAP_SHARED, sl->memfd, 0);
                if (sl->map == MAP_FAILED) sl->map = NULL;
            }
            sl->state = 1;
            fprintf(g_log, "  sf: dequeueBuffer req %ux%u fmt=%d "
                    "usage=%#llx ts=%d -> slot %d %ux%u realloc=%d\n",
                    bw, bh, fmt, (unsigned long long)usage, get_ts,
                    slot, v->w, v->h, realloced);
            parcel_wr_i32(&w, slot);
            /* Fence flattenable: len=4, fdCount=0, hasFd=0
             * (supervisor buffers are ready immediately). */
            parcel_wr_i32(&w, 4);
            parcel_wr_i32(&w, 0);
            parcel_wr_i32(&w, 0);
            parcel_wr_i64(&w, 0); /* bufferAge */
            if (get_ts) {
                /* Empty FrameEventHistoryDelta flattenable:
                 * minFlattenedSize=28 (24B header + count u32=0). */
                static const uint8_t delta[28] = { 0 };
                parcel_wr_i32(&w, 28);
                parcel_wr_i32(&w, 0);
                parcel_wr_bytes(&w, delta, sizeof(delta));
            }
            /* status: BUFFER_NEEDS_REALLOCATION (1<<0) when the
             * slot was (re)allocated; real libgui Surface only
             * requestBuffers then, raw frame_test always does. */
            parcel_wr_i32(&w, realloced ? 1 : 0);
            break;
        }
        case 6: { /* queueBuffer(slot, QueueBufferInput) */
            int32_t slot = parcel_rd_i32(&r);
            /* QueueBufferInput flattenable header + prefix (fix10
             * log): i32 len, i32 fdCount, i64 timestamp, ...,
             * i32 api is the last i32 of the payload. */
            size_t in_pos = r.pos;
            int32_t in_len = parcel_rd_i32(&r);
            int32_t in_fds = parcel_rd_i32(&r);
            int64_t in_ts = parcel_rd_i64(&r);
            int32_t in_api = -1;
            if (in_len >= 4 && in_pos + 8 + (size_t)in_len <= r.size)
                memcpy(&in_api,
                       r.data + in_pos + 8 + (size_t)in_len - 4, 4);
            fprintf(g_log, "  sf: queueBuffer req slot=%d "
                    "inputLen=%d inputFds=%d ts=%lld api=%d\n",
                    slot, in_len, in_fds, (long long)in_ts, in_api);
            if (slot >= 0 && slot < 4 && v->slots[slot].memfd >= 0) {
                v->slots[slot].state = 2;
                v->frames++;
                virt_write_frame(v, &v->slots[slot]);
                /* single-layer compositor: buffer is free again
                 * immediately after present (no vsync queue yet) */
                v->slots[slot].state = 0;
            }
            parcel_wr_queue_output(&w, v, 0);
            parcel_wr_i32(&w, 0); /* status */
            fprintf(g_log, "  sf: queueBuffer reply slot=%d "
                    "outputLen=61 status=0 frames=%llu\n",
                    slot, (unsigned long long)v->frames);
            break;
        }
        case 7: /* cancelBuffer(slot, fence) */
            parcel_wr_i32(&w, 0);
            break;
        case 8: { /* query(what) */
            int32_t what = parcel_rd_i32(&r);
            int32_t val = 0;
            /* system/window.h ANativeWindowQuery (verified against
             * guest libgui Surface::query jump table, P5a):
             * WIDTH=0 HEIGHT=1 FORMAT=2 MIN_UNDEQUEUED_BUFFERS=3
             * QUEUES_TO_WINDOW_COMPOSER=4 CONSUMER_RUNNING_BEHIND=5
             * DEFAULT_WIDTH=6 DEFAULT_HEIGHT=7 TRANSFORM_HINT=8
             * NO_BUFFER_AGE=9 ... DEFAULT_DATASPACE=11
             * CONSUMER_USAGE_BITS=12 */
            if (what == 0 || what == 6) val = (int32_t)v->w;
            else if (what == 1 || what == 7) val = (int32_t)v->h;
            else if (what == 2) val = (int32_t)v->format;
            else if (what == 4) val = 1;
            else if (what == 12) val = 0x33; /* consumer usage SW */
            fprintf(g_log, "  sf: query(%d) -> %d\n", what, val);
            parcel_wr_i32(&w, val);
            parcel_wr_i32(&w, 0);
            break;
        }
        case 3: /* detachBuffer(slot) */
        case 4: /* detachNextBuffer: status only (best effort) */
        case 5: /* attachBuffer(slot, buffer) */
            parcel_wr_i32(&w, 0);
            break;
        case 22: /* getLastQueuedBuffer: nonNull=false, status */
            parcel_wr_i32(&w, 0);
            parcel_wr_i32(&w, 0);
            break;
        case 9: { /* connect(listener, api, controlledByApp) */
            r.pos += 28; /* flat binder object + stability word */
            int32_t api = parcel_rd_i32(&r);
            fprintf(g_log, "  sf: connect api=%d -> ok\n", api);
            parcel_wr_queue_output(&w, v, 0);
            parcel_wr_i32(&w, 0);
            break;
        }
        case 10: /* disconnect(api) */
        case 12: /* allocateBuffers: no-op, dequeue allocates */
        case 13: /* allowAllocation */
        case 14: /* setGenerationNumber */
        case 16: /* setMaxDequeuedBufferCount */
        case 17: /* setAsyncMode */
        case 19: /* setSharedBufferMode */
        case 20: /* setAutoRefresh */
        case 21: /* setDequeueTimeout */
            parcel_wr_i32(&w, 0);
            break;
        case 15: /* getConsumerName -> String8 */
            parcel_wr_string8(&w, v->name);
            parcel_wr_i32(&w, 0);
            break;
        case 18: /* getNextFrameNumber */
            parcel_wr_i64(&w, (int64_t)(v->frames + 1));
            parcel_wr_i32(&w, 0);
            break;
        case 23: /* getUniqueId */
            parcel_wr_i32(&w, 0); /* actualResult first (Bp) */
            parcel_wr_i64(&w, (int64_t)node->id);
            break;
        default:
            fprintf(g_log, "  sf: IGBP code %u unhandled, ok reply\n",
                    txn->code);
            parcel_wr_i32(&w, 0);
            break;
        }
    } else {
        parcel_wr_i32(&w, 0);
    }
reply:
    /* P6 fix2: every SF/client txn + reply size on stderr so one
     * DIAG photo shows createConnection/createSurface/apply
     * order (fix1 photo DIAG tail cut sf: virt lines). GBP
     * dequeue/queue excluded: per-frame spam. */
    if (node->virt == VIRT_SF || node->virt == VIRT_SF_CLIENT)
        fprintf(stderr, "sf: reply kind=%d code=%u bytes=%zu "
                "oneway=%d to %d\n", node->virt, txn->code, w.size,
                !!(txn->flags & TF_ONE_WAY), from->tgid);
    if (txn->flags & TF_ONE_WAY) {
        free(w.data);
        return;
    }
    struct btxn *reply = calloc(1, sizeof(*reply));
    reply->id = g_next_txn_id++;
    reply->domain = 0;
    reply->from_tgid = 0;
    reply->to_tgid = from->tgid;
    reply->to_tid = txn->from_tid;
    reply->code = txn->code;
    reply->is_reply = 1;
    reply->pre_transformed = 1;
    reply->data = w.data;
    reply->data_size = w.size;
    reply->offsets_size = w.noffsets * sizeof(uint64_t);
    reply->offsets = malloc(reply->offsets_size ? reply->offsets_size : 8);
    memcpy(reply->offsets, w.offsets, reply->offsets_size);
    reply->n_install_fds = n_install;
    for (int i = 0; i < n_install; i++) {
        reply->install_fds[i] = install_fds[i];
        reply->install_fd_offsets[i] = install_offs[i];
    }
    bproc_queue_txn(from, reply);
}

/* HIDL IServiceManager (hwbinder handle 0) fallback, fix7/8.
 * Guest libhidlbase proof (SM-S911B disassembly): BpHwService
 * Manager _hidl_getTransport transacts code 3 and _hidl_register
 * PassthroughClient code 8, sync with TF_ACCEPT_FDS (flags 0x10
 * on device). Request parcel for mapper/default is 204 bytes:
 *   [0,44)    writeInterfaceToken: raw C string
 *             "android.hidl.manager@1.0::IServiceManager" + NUL,
 *             padded to 4 (hardware::Parcel, not String16)
 *   [44,84)   binder_buffer_object: writeBuffer(&hidl_string,16)
 *   [84,124)  binder_buffer_object HAS_PARENT parent=0 poff=0:
 *             writeEmbeddedBuffer(name chars, size+1)
 *   [124,164) binder_buffer_object: writeBuffer(&hidl_string,16)
 *   [164,204) binder_buffer_object HAS_PARENT parent=2 poff=0:
 *             writeEmbeddedBuffer(instance chars, size+1)
 * The hidl_string structs and their chars live OUTSIDE the parcel
 * in the sender (object.buffer is a sender VA); fix7 scanned only
 * the 204 inline bytes, found no name, and routed to the real
 * hwservicemanager, which then dereferenced sender VAs and
 * segfaulted. Fix8 reads the pointed buffers from the sender and
 * also copies PTR buffers into the receiver arena on delivery.
 * Reply = hardware::Status (i32 exception, 0 = ok) then, for
 * getTransport, writeUint8 transport (EMPTY=0, HWBINDER=1,
 * PASSTHROUGH=2). Controlled fallback: supervisor answers only
 * getTransport/registerPassthroughClient for the graphics mapper
 * and allocator (P6 BLAST allocation) default instances;
 * everything else routes to hwservicemanager. */
#define HW_MAPPER_FQNAME \
    "android.hardware.graphics.mapper@4.0::IMapper"
static void hw_note_string(const char *s, char *name, size_t name_cap,
                           char *inst, size_t inst_cap,
                           int *exact, int *is_default) {
    if (strstr(s, HW_MAPPER_FQNAME)) *exact = 1;
    if (!strcmp(s, "default")) *is_default = 1;
    if (strstr(s, "::") && !name[0] &&
        !strstr(s, "IServiceManager"))
        snprintf(name, name_cap, "%s", s);
    else if (name[0] && !inst[0] && !strstr(s, "::"))
        snprintf(inst, inst_cap, "%s", s);
}
static void hw_scan_strings(const unsigned char *data, size_t size,
                            char *name, size_t name_cap,
                            char *inst, size_t inst_cap,
                            int *exact, int *is_default) {
    size_t i = 0;
    while (i < size) {
        if (data[i] < 0x21 || data[i] > 0x7e) { i++; continue; }
        size_t j = i;
        while (j < size && data[j] >= 0x21 && data[j] <= 0x7e) j++;
        size_t len = j - i;
        if (len >= 4 && (j == size || data[j] == 0)) {
            char buf[192];
            size_t n = len >= sizeof(buf) ? sizeof(buf) - 1 : len;
            memcpy(buf, data + i, n);
            buf[n] = 0;
            hw_note_string(buf, name, name_cap, inst, inst_cap,
                           exact, is_default);
        }
        i = j;
    }
}
/* Parse name/instance from inline bytes plus every PTR buffer
 * pointed to by the parcel objects (read from the sender).
 * summary gets a compact object map for the DIAG photo, e.g.
 * "44:P16/0 84:P46/1p0+0 124:P16/0 164:P8/1p2+0". */
static void hw_parse_strings(pid_t from_tid, struct btxn *txn,
                             char *name, size_t name_cap,
                             char *inst, size_t inst_cap,
                             int *exact, int *is_default,
                             char *summary, size_t summary_cap) {
    name[0] = inst[0] = 0;
    *exact = *is_default = 0;
    if (summary_cap) summary[0] = 0;
    hw_scan_strings(txn->data, txn->data_size, name, name_cap,
                    inst, inst_cap, exact, is_default);
    size_t noff = txn->offsets_size / sizeof(uint64_t);
    size_t used = 0;
    for (size_t i = 0; i < noff; i++) {
        uint64_t off = txn->offsets[i];
        char ent[64];
        if (off + 4 > txn->data_size) {
            snprintf(ent, sizeof(ent), "%s%llu:bad",
                     used ? " " : "", (unsigned long long)off);
        } else {
            uint32_t type;
            memcpy(&type, txn->data + off, 4);
            if (type != BINDER_TYPE_PTR ||
                off + sizeof(struct binder_buffer_object) >
                    txn->data_size) {
                snprintf(ent, sizeof(ent), "%s%llu:t%08x",
                         used ? " " : "",
                         (unsigned long long)off, type);
            } else {
                struct binder_buffer_object o;
                memcpy(&o, txn->data + off, sizeof(o));
                if (o.flags & BINDER_BUFFER_FLAG_HAS_PARENT)
                    snprintf(ent, sizeof(ent),
                             "%s%llu:P%llu/%up%llu+%llu",
                             used ? " " : "",
                             (unsigned long long)off,
                             (unsigned long long)o.length, o.flags,
                             (unsigned long long)o.parent,
                             (unsigned long long)o.parent_offset);
                else
                    snprintf(ent, sizeof(ent), "%s%llu:P%llu/%u",
                             used ? " " : "",
                             (unsigned long long)off,
                             (unsigned long long)o.length, o.flags);
                size_t cap = o.length > 8192 ? 8192
                                             : (size_t)o.length;
                unsigned char *buf = malloc(cap ? cap : 1);
                if (buf && cap &&
                    child_read(from_tid, (uintptr_t)o.buffer, buf,
                               cap) == (ssize_t)cap) {
                    hw_scan_strings(buf, cap, name, name_cap,
                                    inst, inst_cap, exact,
                                    is_default);
                    /* Parent object = hidl_string struct
                     * {char *mBuffer; u32 mSize; bool mOwns}:
                     * follow it too, in case the embedded
                     * object is absent or unreadable. */
                    if (!(o.flags &
                          BINDER_BUFFER_FLAG_HAS_PARENT) &&
                        o.length == 16 && cap == 16) {
                        uint64_t chars;
                        uint32_t sz;
                        memcpy(&chars, buf, 8);
                        memcpy(&sz, buf + 8, 4);
                        if (chars && sz < 512) {
                            char sbuf[512];
                            size_t want = sz + 1;
                            if (child_read(from_tid,
                                           (uintptr_t)chars,
                                           sbuf, want) ==
                                    (ssize_t)want) {
                                sbuf[sz] = 0;
                                hw_note_string(sbuf, name, name_cap,
                                               inst, inst_cap,
                                               exact, is_default);
                            }
                        }
                    }
                } else if (cap) {
                    size_t el = strlen(ent);
                    snprintf(ent + el, sizeof(ent) - el, "!read");
                }
                free(buf);
            }
        }
        size_t el = strlen(ent);
        if (used + el + 1 <= summary_cap) {
            memcpy(summary + used, ent, el + 1);
            used += el;
        }
    }
}

static void hw_reply_status(struct bproc *from, struct btxn *txn,
                            int with_transport, int transport) {
    struct parcel_wr w = { 0 };
    parcel_wr_i32(&w, 0); /* hardware::Status ok */
    if (with_transport)
        parcel_wr_i32(&w, transport); /* writeUint8 = i32 slot */
    if (txn->flags & TF_ONE_WAY) { free(w.data); return; }
    struct btxn *reply = calloc(1, sizeof(*reply));
    reply->id = g_next_txn_id++;
    reply->domain = 1;
    reply->from_tgid = 0;
    reply->to_tgid = from->tgid;
    reply->to_tid = txn->from_tid;
    reply->code = txn->code;
    reply->is_reply = 1;
    reply->pre_transformed = 1;
    reply->data = w.data;
    reply->data_size = w.size;
    reply->offsets = malloc(8);
    bproc_queue_txn(from, reply);
}

/* Route a BC_TRANSACTION. Appends BR command(s) to out; returns
 * bytes appended. */
static size_t binder_route_txn(int nfd, struct bproc *from, pid_t from_tid,
                               struct binder_txn_data *tr,
                               unsigned char *out, size_t cap) {
    struct btxn *txn = calloc(1, sizeof(*txn));
    txn->id = g_next_txn_id++;
    txn->domain = from->domain;
    txn->from_tgid = from->tgid;
    txn->from_tid = from_tid;
    txn->code = tr->code;
    txn->flags = tr->flags;
    txn->data_size = tr->data_size;
    txn->offsets_size = tr->offsets_size;
    if (txn->data_size > 2 * 1024 * 1024 ||
        txn->offsets_size > 64 * 1024) {
        btxn_free(txn);
        uint32_t br = BR_FAILED_REPLY;
        if (cap >= 4) memcpy(out, &br, 4);
        return cap >= 4 ? 4 : 0;
    }
    txn->data = malloc(txn->data_size ? txn->data_size : 1);
    txn->offsets = malloc(txn->offsets_size ? txn->offsets_size : 8);
    if ((txn->data_size &&
         child_read(from_tid, tr->data.ptr.buffer, txn->data,
                    txn->data_size) < 0) ||
        (txn->offsets_size &&
         child_read(from_tid, tr->data.ptr.offsets, txn->offsets,
                    txn->offsets_size) < 0)) {
        btxn_free(txn);
        uint32_t br = BR_FAILED_REPLY;
        if (cap >= 4) memcpy(out, &br, 4);
        return cap >= 4 ? 4 : 0;
    }
    snprintf(txn->secctx, sizeof(txn->secctx), "%s",
             selinux_context_for_tgid(from->tgid));
    uint32_t handle = tr->target.handle;
    fprintf(g_log, "  binder: BC_TRANSACTION handle=%u code=%u flags=%x "
            "from %d/%d data=%zu off=%zu\n",
            handle, tr->code, tr->flags, from->tgid, from_tid,
            txn->data_size, txn->offsets_size);
    if (handle == 0) {
        /* A claimer killed and reaped by its guest parent may not
         * have been noticed yet (death check runs between
         * notifies); routing to it would queue into a dead proc
         * and hang the client instead of resuming the registry. */
        if (g_ctx_mgr[from->domain] &&
            binder_proc_gone(g_ctx_mgr[from->domain]))
            binder_proc_died(nfd, g_ctx_mgr[from->domain]);
        pid_t mgr = g_ctx_mgr[from->domain];
        if (from->domain == 1) {
            char hwname[192], hwinst[96], hwobjs[256];
            int hwexact = 0, hwdefault = 0;
            hw_parse_strings(from_tid, txn,
                             hwname, sizeof(hwname),
                             hwinst, sizeof(hwinst),
                             &hwexact, &hwdefault,
                             hwobjs, sizeof(hwobjs));
            fprintf(stderr, "hw: txn code=%u flags=%x from=%d "
                    "name=%s inst=%s mgr=%d data=%zu objs=[%s] "
                    "exact=%d default=%d\n",
                    tr->code, tr->flags, from->tgid,
                    hwname[0] ? hwname : "?", hwinst[0] ? hwinst : "?",
                    mgr, txn->data_size, hwobjs, hwexact, hwdefault);
            fprintf(g_log, "  hw: txn code=%u from=%d name=%s "
                    "inst=%s mgr=%d objs=[%s]\n", tr->code, from->tgid,
                    hwname, hwinst, mgr, hwobjs);
            /* Fallback even if structural parse only found the
             * exact fqname + "default" in a pointed buffer; this
             * transaction must not reach hwservicemanager. */
            if ((tr->code == 3 || tr->code == 8) &&
                (hwexact || strstr(hwname, "graphics.mapper") ||
                 strstr(hwname, "graphics.allocator@4.0")) &&
                (hwdefault || !hwinst[0] ||
                 !strcmp(hwinst, "default"))) {
                fprintf(stderr, "hw: %s(%s/%s) -> %s "
                        "(supervisor fallback)\n",
                        tr->code == 3 ? "getTransport"
                                      : "registerPassthroughClient",
                        hwname, hwinst,
                        tr->code == 3 ? "passthrough" : "ok");
                hw_reply_status(from, txn, tr->code == 3, 2);
                btxn_free(txn);
                uint32_t br = BR_TRANSACTION_COMPLETE;
                if (cap >= 4) memcpy(out, &br, 4);
                return cap >= 4 ? 4 : 0;
            }
        }
        if (mgr && from->domain == 0 &&
            (tr->code == 1 || tr->code == 2)) {
            /* Virtual SurfaceFlinger cannot register with the real
             * servicemanager; answer get/checkService for it from
             * the supervisor registry, route everything else. */
            struct parcel_rd pr = { txn->data, txn->data_size, 0 };
            (void)parcel_rd_i32(&pr); (void)parcel_rd_i32(&pr);
            (void)parcel_rd_i32(&pr);
            char ifc[128] = "", nm[160] = "";
            parcel_rd_string16(&pr, ifc, sizeof(ifc));
            parcel_rd_string16(&pr, nm, sizeof(nm));
            if (!strcmp(nm, "SurfaceFlinger") ||
                !strcmp(nm, "SurfaceFlingerAIDL") ||
                !strcmp(nm, "skernel.producer") ||
                !strcmp(nm, "media.audio_policy") ||
                !strcmp(nm, "apexservice")) {
                binder_registry_txn(nfd, from, txn);
                btxn_free(txn);
                uint32_t br = BR_TRANSACTION_COMPLETE;
                if (cap >= 4) memcpy(out, &br, 4);
                return cap >= 4 ? 4 : 0;
            }
        }
        if (mgr) {
            /* Including mgr == sender: the context manager's own
             * handle-0 transactions (addService("manager") shape)
             * are delivered to its threadpool like the kernel,
             * not answered by the supervisor registry. */
            fprintf(g_log, "  binder: handle0 code=%u from %d routed "
                    "to context manager %d\n", tr->code, from->tgid,
                    mgr);
            struct bproc *to = bproc_get(mgr, from->domain, 0);
            if (!to || !to->alive) goto dead;
            txn->to_tgid = mgr;
            txn->want_secctx = g_ctx_mgr_secctx[from->domain];
            txn->target_ptr = g_ctx_mgr_ptr[from->domain];
            txn->target_cookie = g_ctx_mgr_cookie[from->domain];
            if (!(txn->flags & TF_ONE_WAY)) {
                txn->next = g_inflight;
                g_inflight = txn;
                /* queue a copy for delivery; inflight keeps routing
                 * info, delivery frees its copy */
                struct btxn *copy = malloc(sizeof(*copy));
                *copy = *txn;
                copy->data = malloc(txn->data_size ? txn->data_size : 1);
                memcpy(copy->data, txn->data, txn->data_size);
                copy->offsets = malloc(txn->offsets_size ? txn->offsets_size : 8);
                memcpy(copy->offsets, txn->offsets, txn->offsets_size);
                bproc_queue_txn(to, copy);
            } else {
                bproc_queue_txn(to, txn);
            }
            binder_try_deliver(nfd, to);
            uint32_t br = BR_TRANSACTION_COMPLETE;
            if (cap >= 4) memcpy(out, &br, 4);
            return cap >= 4 ? 4 : 0;
        }
        if (from->domain == 0) {
            binder_registry_txn(nfd, from, txn);
            btxn_free(txn);
            uint32_t br = BR_TRANSACTION_COMPLETE;
            if (cap >= 4) memcpy(out, &br, 4);
            return cap >= 4 ? 4 : 0;
        }
        goto dead;
    }
    {
        struct bhandle *h = bhandle_lookup(from, handle);
        struct bnode *node = h ? bnode_by_id(h->node) : NULL;
        if (!node) {
            fprintf(stderr, "binder: BR_FAILED_REPLY from=%d "
                    "handle=%u code=%u reason=no-node\n",
                    from->tgid, handle, tr->code);
            btxn_free(txn);
            uint32_t br = BR_FAILED_REPLY;
            if (cap >= 4) memcpy(out, &br, 4);
            return cap >= 4 ? 4 : 0;
        }
        if (node->virt) {
            binder_virt_txn(nfd, from, node, txn);
            btxn_free(txn);
            uint32_t br = BR_TRANSACTION_COMPLETE;
            if (cap >= 4) memcpy(out, &br, 4);
            return cap >= 4 ? 4 : 0;
        }
        if (node->alive && binder_proc_gone(node->owner))
            binder_proc_died(nfd, node->owner);
        if (!node->alive) goto dead;
        struct bproc *to = bproc_get(node->owner, from->domain, 0);
        if (!to || !to->alive) goto dead;
        txn->to_tgid = node->owner;
        txn->want_secctx = node->want_secctx;
        txn->node = node->id;
        txn->target_ptr = node->ptr;
        txn->target_cookie = node->cookie;
        if (!(txn->flags & TF_ONE_WAY)) {
            struct btxn *copy = malloc(sizeof(*copy));
            *copy = *txn;
            copy->data = malloc(txn->data_size ? txn->data_size : 1);
            memcpy(copy->data, txn->data, txn->data_size);
            copy->offsets = malloc(txn->offsets_size ? txn->offsets_size : 8);
            memcpy(copy->offsets, txn->offsets, txn->offsets_size);
            txn->next = g_inflight;
            g_inflight = txn;
            bproc_queue_txn(to, copy);
        } else {
            bproc_queue_txn(to, txn);
        }
        binder_try_deliver(nfd, to);
        uint32_t br = BR_TRANSACTION_COMPLETE;
        if (cap >= 4) memcpy(out, &br, 4);
        return cap >= 4 ? 4 : 0;
    }
dead:
    fprintf(stderr, "binder: BR_DEAD_REPLY from=%d handle=%u "
            "code=%u domain=%d\n", from->tgid, handle, tr->code,
            from->domain);
    btxn_free(txn);
    {
        uint32_t br = BR_DEAD_REPLY;
        if (cap >= 4) memcpy(out, &br, 4);
        return cap >= 4 ? 4 : 0;
    }
}

/* BC_REPLY from a server thread. */
static size_t binder_route_reply(int nfd, struct bproc *from, pid_t from_tid,
                                 struct binder_txn_data *tr,
                                 unsigned char *out, size_t cap) {
    struct bthread *th = bthread_get(from_tid);
    uint64_t txn_id = th->depth ? th->stack[--th->depth] : 0;
    struct btxn **pp = &g_inflight;
    struct btxn *orig = NULL;
    while (*pp) {
        if ((*pp)->id == txn_id) {
            orig = *pp;
            *pp = orig->next;
            break;
        }
        pp = &(*pp)->next;
    }
    if (!orig) {
        fprintf(g_log, "  binder: BC_REPLY with no in-flight txn "
                "(tid %d)\n", from_tid);
        uint32_t br = BR_TRANSACTION_COMPLETE;
        if (cap >= 4) memcpy(out, &br, 4);
        return cap >= 4 ? 4 : 0;
    }
    struct btxn *reply = calloc(1, sizeof(*reply));
    reply->id = g_next_txn_id++;
    reply->domain = from->domain;
    reply->from_tgid = from->tgid;
    reply->from_tid = from_tid;
    reply->to_tgid = orig->from_tgid;
    reply->to_tid = orig->from_tid;
    reply->code = orig->code;
    reply->flags = tr->flags;
    reply->is_reply = 1;
    reply->data_size = tr->data_size;
    reply->offsets_size = tr->offsets_size;
    reply->data = malloc(reply->data_size ? reply->data_size : 1);
    reply->offsets = malloc(reply->offsets_size ? reply->offsets_size : 8);
    if (reply->data_size)
        child_read(from_tid, tr->data.ptr.buffer, reply->data,
                   reply->data_size);
    if (reply->offsets_size)
        child_read(from_tid, tr->data.ptr.offsets, reply->offsets,
                   reply->offsets_size);
    fprintf(g_log, "  binder: BC_REPLY %d -> %d/%d (%zu bytes) "
            "ints=%d %d %d\n",
            from->tgid, reply->to_tgid, reply->to_tid, reply->data_size,
            reply->data_size >= 4 ? *(int32_t *)reply->data : -99,
            reply->data_size >= 8 ? *(int32_t *)(reply->data + 4) : -99,
            reply->data_size >= 12 ? *(int32_t *)(reply->data + 8) : -99);
    fprintf(g_log, "  binder: BC_REPLY buffer %#llx offsets_size=%zu\n",
            (unsigned long long)tr->data.ptr.buffer,
            reply->offsets_size);
    if (reply->data_size && reply->data_size <= 64) {
        fprintf(g_log, "  binder: BC_REPLY parcel:");
        for (size_t i = 0; i < reply->data_size; i++)
            fprintf(g_log, " %02x", reply->data[i]);
        fprintf(g_log, "\n");
    }
    struct bproc *to = bproc_get(reply->to_tgid, from->domain, 0);
    btxn_free(orig);
    if (to && to->alive) {
        bproc_queue_txn(to, reply);
        binder_try_deliver(nfd, to);
    } else {
        btxn_free(reply);
    }
    uint32_t br = BR_TRANSACTION_COMPLETE;
    if (cap >= 4) memcpy(out, &br, 4);
    return cap >= 4 ? 4 : 0;
}

static void binder_ref_change(int nfd, struct bproc *from, uint32_t handle,
                              int strong_delta, int weak_delta) {
    struct bhandle *h = bhandle_lookup(from, handle);
    if (!h) return;
    struct bnode *node = bnode_by_id(h->node);
    h->strong += strong_delta;
    h->weak += weak_delta;
    if (!node || !node->alive) return;
    int prev_strong = node->strong_total;
    int prev_weak = node->weak_total;
    node->strong_total += strong_delta;
    node->weak_total += weak_delta;
    struct bproc *owner = bproc_get(node->owner, node->domain, 0);
    if (!owner || !owner->alive || owner->tgid == from->tgid) return;
    if (prev_strong > 0 && node->strong_total <= 0)
        bproc_queue_ptr_cookie(owner, BR_RELEASE, node->ptr, node->cookie);
    if (prev_weak > 0 && node->weak_total <= 0)
        bproc_queue_ptr_cookie(owner, BR_DECREFS, node->ptr, node->cookie);
    binder_try_deliver(nfd, owner);
}

/* Process death (or binder fd close): nodes die, death recipients
 * notified, in-flight senders get BR_DEAD_REPLY, ctx mgr released. */
static void binder_proc_died(int nfd, pid_t tgid) {
    fprintf(stderr, "binder: proc-died tgid=%d\n", tgid);
    for (int d = 0; d < 3; d++)
        if (g_ctx_mgr[d] == tgid) {
            fprintf(g_log, "  binder: context manager %d (domain %d) "
                    "gone\n", tgid, d);
            fprintf(stderr, "hw: context manager %d domain %d gone\n",
                    tgid, d);
            g_ctx_mgr[d] = 0;
            g_ctx_mgr_ptr[d] = 0;
            g_ctx_mgr_cookie[d] = 0;
            g_ctx_mgr_secctx[d] = 0;
        }
    for (struct bproc *p = g_bprocs; p; p = p->next) {
        if (p->tgid != tgid || !p->alive) continue;
        p->alive = 0;
        if (p->event_fd >= 0) {
            close(p->event_fd);
            p->event_fd = -1;
        }
        fprintf(g_log, "  binder: proc %d domain %d died\n", tgid,
                p->domain);
        /* drop its waiters: their notify ids are invalid now */
        struct bwaiter **wp = &g_bwaiters;
        while (*wp) {
            if ((*wp)->tgid == tgid && (*wp)->domain == p->domain) {
                struct bwaiter *dead_w = *wp;
                *wp = dead_w->next;
                free(dead_w);
            } else wp = &(*wp)->next;
        }
        /* queued incoming txns: sync senders get dead reply */
        while (p->queue_head) {
            struct btxn *txn = p->queue_head;
            p->queue_head = txn->next;
            btxn_free(txn);
        }
        p->queue_tail = NULL;
    }
    /* nodes owned by tgid die; notify death registrants */
    for (struct bnode *node = g_bnodes; node; node = node->next) {
        if (node->owner != tgid || !node->alive) continue;
        node->alive = 0;
        for (struct bproc *p = g_bprocs; p; p = p->next) {
            if (!p->alive || p->domain != node->domain) continue;
            for (struct bdeath *dr = p->deaths; dr; dr = dr->next) {
                if (dr->node != node->id) continue;
                unsigned char buf[12];
                uint32_t br = BR_DEAD_BINDER;
                memcpy(buf, &br, 4);
                memcpy(buf + 4, &dr->cookie, 8);
                bproc_queue_cmd(p, buf, sizeof(buf));
                fprintf(g_log, "  binder: BR_DEAD_BINDER -> %d\n",
                        p->tgid);
                fprintf(stderr, "binder: BR_DEAD_BINDER -> %d "
                        "node=%lld owner=%d reason=owner-died\n",
                        p->tgid, (long long)node->id, tgid);
                binder_try_deliver(nfd, p);
            }
        }
    }
    /* in-flight txns to tgid: sender gets BR_DEAD_REPLY */
    struct btxn **pp = &g_inflight;
    while (*pp) {
        struct btxn *txn = *pp;
        if (txn->to_tgid == tgid) {
            *pp = txn->next;
            struct bproc *from = bproc_get(txn->from_tgid, txn->domain, 0);
            if (from && from->alive) {
                /* deliver as a cmd; thread waiting for reply reads it.
                 * If it is blocked in WRITE_READ, wake it. */
                bproc_queue_simple_tid(from, BR_DEAD_REPLY, txn->from_tid);
                binder_try_deliver(nfd, from);
            }
            btxn_free(txn);
        } else pp = &(*pp)->next;
    }
    /* services owned by dead nodes are dropped lazily on lookup */
}

/* Is this guest process gone (or zombie)? Supervisor only reaps its
 * own descendants; a guest daemon reaped by its guest parent still
 * has to trigger binder death notifications, so poll liveness. */
static int binder_proc_gone(pid_t pid) {
    char path[64], buf[512];
    snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return errno == ENOENT;
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    char *rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ') return 0;
    return rp[2] == 'Z' || rp[2] == 'X';
}
static void binder_check_deaths(int nfd) {
    for (struct bproc *p = g_bprocs; p; p = p->next) {
        if (p->alive && binder_proc_gone(p->tgid))
            binder_proc_died(nfd, p->tgid);
    }
}

/* ioctl on a binder fd. May defer the notify (blocking read). */
static void handle_binder_ioctl(int nfd, struct seccomp_notif *req,
                                struct tracee *t, int domain) {
    /* ioctl request is 32-bit; musl sign-extends it (int prototype),
     * bionic/glibc zero-extend. Kernel truncates -- so do we. */
    unsigned long cmd = req->data.args[1] & 0xffffffffUL;
    uint64_t arg = req->data.args[2];
    struct bproc *p = bproc_get(t->tgid, domain, 1);
    if (p->event_fd < 0) {
        /* inherited binder fd (fork): grab a dup so we can signal
         * readiness for this endpoint too */
        int efd = pidfd_getfd_from(t->tgid, (int)req->data.args[0]);
        if (efd >= 0) p->event_fd = efd;
    }
    if (cmd == BINDER_VERSION) {
        int32_t v = BINDER_PROTOCOL_VERSION;
        if (arg && child_write(req->pid, arg, &v, 4) < 0)
            respond(nfd, req, 0, -EFAULT, 0);
        else
            respond(nfd, req, 0, 0, 0);
        return;
    }
    if (cmd == BINDER_SET_CONTEXT_MGR ||
        cmd == BINDER_SET_CONTEXT_MGR_EXT) {
        fprintf(g_log, "  binder: SET_CONTEXT_MGR%s attempt by pid %d "
                "(tgid %d) domain %d\n",
                cmd == BINDER_SET_CONTEXT_MGR_EXT ? "_EXT" : "",
                req->pid, t->tgid, domain);
        if (g_ctx_mgr[domain] && g_ctx_mgr[domain] != t->tgid) {
            fprintf(g_log, "  binder: SET_CONTEXT_MGR domain %d by %d "
                    "refused, held by %d\n", domain, t->tgid,
                    g_ctx_mgr[domain]);
            respond(nfd, req, 0, -EBUSY, 0);
        } else {
            g_ctx_mgr[domain] = t->tgid;
            g_ctx_mgr_secctx[domain] = 0;
            g_ctx_mgr_ptr[domain] = 0;
            g_ctx_mgr_cookie[domain] = 0;
            if (cmd == BINDER_SET_CONTEXT_MGR_EXT && arg) {
                struct flat_binder_object o;
                if (child_read(req->pid, arg, &o, sizeof(o)) ==
                        (ssize_t)sizeof(o)) {
                    g_ctx_mgr_secctx[domain] =
                        !!(o.flags & FLAT_BINDER_FLAG_TXN_SECURITY_CTX);
                    g_ctx_mgr_ptr[domain] = o.u.binder;
                    g_ctx_mgr_cookie[domain] = o.cookie;
                }
            } else if (arg) {
                /* plain SET_CONTEXT_MGR: arg is the binder ptr */
                g_ctx_mgr_ptr[domain] = arg;
                g_ctx_mgr_cookie[domain] = arg;
            }
            fprintf(g_log, "  binder: %d is context manager domain %d "
                    "ptr=%#llx cookie=%#llx secctx=%d ctx=%s\n",
                    t->tgid, domain,
                    (unsigned long long)g_ctx_mgr_ptr[domain],
                    (unsigned long long)g_ctx_mgr_cookie[domain],
                    g_ctx_mgr_secctx[domain],
                    selinux_context_for_tgid(t->tgid));
            respond(nfd, req, 0, 0, 0);
        }
        return;
    }
    if (cmd == BINDER_SET_MAX_THREADS) {
        uint32_t v = 0;
        if (arg) child_read(req->pid, arg, &v, sizeof(v));
        p->max_threads = (int)v;
        fprintf(g_log, "  binder: pid %d max_threads=%d\n", t->tgid,
                p->max_threads);
        respond(nfd, req, 0, 0, 0);
        return;
    }
    if (cmd == BINDER_ENABLE_ONEWAY_SPAM_DETECTION) {
        respond(nfd, req, 0, 0, 0);
        return;
    }
    if (cmd == BINDER_FREEZE) {
        /* binder_freeze_info {u32 pid, enable, timeout_ms}: we never
         * freeze guest processes; ack so callers do not retry. */
        fprintf(g_log, "  binder: FREEZE by %d -> ack (no-op)\n",
                t->tgid);
        respond(nfd, req, 0, 0, 0);
        return;
    }
    if (cmd == BINDER_GET_NODE_DEBUG_INFO) {
        /* {u64 ptr, u64 cookie, u32 has_strong, u32 has_weak} */
        uint32_t has[2] = { 1, 1 };
        if (arg) child_write(req->pid, arg + 16, has, sizeof(has));
        respond(nfd, req, 0, 0, 0);
        return;
    }
    if (cmd == BINDER_GET_NODE_INFO_FOR_REF) {
        /* {u32 handle, u32 strong, u32 weak, u32 reserved[3]} */
        uint32_t handle = 0;
        if (arg) child_read(req->pid, arg, &handle, 4);
        struct bhandle *h = bhandle_lookup(p, handle);
        uint32_t counts[2] = { h ? (uint32_t)h->strong : 0,
                               h ? (uint32_t)h->weak : 0 };
        if (arg) child_write(req->pid, arg + 4, counts, sizeof(counts));
        respond(nfd, req, 0, 0, 0);
        return;
    }
    if (cmd == BINDER_GET_EXTENDED_ERROR) {
        /* {s32 id, u32 command, s32 param}: id 0 = no error */
        int32_t zero[3] = { 0, 0, 0 };
        if (arg) child_write(req->pid, arg, zero, sizeof(zero));
        respond(nfd, req, 0, 0, 0);
        return;
    }
    if (cmd == BINDER_SET_IDLE_TIMEOUT ||
        cmd == BINDER_SET_IDLE_PRIORITY || cmd == BINDER_THREAD_EXIT) {
        if (cmd == BINDER_THREAD_EXIT) {
            struct bthread *th = bthread_get(req->pid);
            if (th->looper && p->looper_threads > 0) p->looper_threads--;
            th->looper = 0;
        }
        respond(nfd, req, 0, 0, 0);
        return;
    }
    if (cmd != BINDER_WRITE_READ) {
        fprintf(g_log, "  binder: unknown ioctl %#lx by pid %d "
                "(tgid %d) -> -EINVAL\n", cmd, req->pid, t->tgid);
        respond(nfd, req, 0, -EINVAL, 0);
        return;
    }
    struct binder_write_read wr;
    if (child_read(req->pid, arg, &wr, sizeof(wr)) != (ssize_t)sizeof(wr)) {
        respond(nfd, req, 0, -EFAULT, 0);
        return;
    }
    if (wr.write_size < 0 || wr.write_size > 1024 * 1024 ||
        wr.read_size < 0 || wr.read_size > 1024 * 1024) {
        respond(nfd, req, 0, -EINVAL, 0);
        return;
    }
    unsigned char *wbuf = malloc(wr.write_size ? wr.write_size : 1);
    if (wr.write_size &&
        child_read(req->pid, wr.write_buffer, wbuf, wr.write_size) !=
            (ssize_t)wr.write_size) {
        free(wbuf);
        respond(nfd, req, 0, -EFAULT, 0);
        return;
    }
    if (++p->wr_count <= 50 || p->wr_count % 1000 == 0)
        fprintf(g_log, "  binder: WRITE_READ pid %d wr=%#llx "
                "write=%lld read=%lld first_bc=%#x (#%ld)\n",
                req->pid, (unsigned long long)arg,
                (long long)wr.write_size, (long long)wr.read_size,
                wr.write_size >= 4 ? *(uint32_t *)wbuf : 0,
                p->wr_count);
    /* BRs generated by the write side must be built even when
     * read_size == 0 (flush): they are queued below, not dropped.
     * Capacity therefore exceeds read_size; excess is queued. */
    size_t rcap = (size_t)wr.read_size + 4096;
    unsigned char *rbuf = malloc(rcap);
    size_t rused = 0;
    size_t wpos = 0;
    while (wpos + 4 <= (size_t)wr.write_size) {
        uint32_t bc;
        memcpy(&bc, wbuf + wpos, 4);
        size_t adv = 0;
        if (bc == BC_TRANSACTION || bc == BC_TRANSACTION_SG ||
            bc == BC_REPLY || bc == BC_REPLY_SG) {
            if (wpos + 4 + sizeof(struct binder_txn_data) >
                (size_t)wr.write_size)
                break;
            struct binder_txn_data tr;
            memcpy(&tr, wbuf + wpos + 4, sizeof(tr));
            adv = 4 + sizeof(tr) +
                  ((bc == BC_TRANSACTION_SG || bc == BC_REPLY_SG) ? 8 : 0);
            if (bc == BC_TRANSACTION || bc == BC_TRANSACTION_SG)
                rused += binder_route_txn(nfd, p, req->pid, &tr,
                                          rbuf + rused,
                                          rcap - rused);
            else
                rused += binder_route_reply(nfd, p, req->pid, &tr,
                                            rbuf + rused,
                                            rcap - rused);
        } else if (bc == BC_FREE_BUFFER) {
            uint64_t ptr;
            memcpy(&ptr, wbuf + wpos + 4, 8);
            barena_free(p, ptr);
            adv = 12;
        } else if (bc == BC_INCREFS || bc == BC_ACQUIRE ||
                   bc == BC_RELEASE || bc == BC_DECREFS) {
            uint32_t handle;
            memcpy(&handle, wbuf + wpos + 4, 4);
            binder_ref_change(nfd, p, handle,
                              bc == BC_ACQUIRE ? 1 : bc == BC_RELEASE ? -1 : 0,
                              bc == BC_INCREFS ? 1 : bc == BC_DECREFS ? -1 : 0);
            adv = 8;
        } else if (bc == BC_INCREFS_DONE || bc == BC_ACQUIRE_DONE) {
            adv = 4 + sizeof(struct binder_ptr_cookie);
        } else if (bc == BC_ATTEMPT_ACQUIRE) {
            struct binder_pri_desc pd;
            memcpy(&pd, wbuf + wpos + 4, sizeof(pd));
            struct bhandle *h = bhandle_lookup(p, pd.desc);
            struct bnode *node = h ? bnode_by_id(h->node) : NULL;
            if (rused + 8 <= rcap) {
                uint32_t br = BR_ACQUIRE_RESULT;
                int32_t ok = node && node->alive ? 1 : 0;
                memcpy(rbuf + rused, &br, 4);
                memcpy(rbuf + rused + 4, &ok, 4);
                rused += 8;
            }
            adv = 4 + sizeof(pd);
        } else if (bc == BC_REGISTER_LOOPER || bc == BC_ENTER_LOOPER) {
            struct bthread *th = bthread_get(req->pid);
            if (!th->looper) {
                th->looper = 1;
                p->looper_threads++;
            }
            adv = 4;
        } else if (bc == BC_EXIT_LOOPER) {
            struct bthread *th = bthread_get(req->pid);
            if (th->looper && p->looper_threads > 0) p->looper_threads--;
            th->looper = 0;
            adv = 4;
        } else if (bc == BC_REQUEST_DEATH_NOTIFICATION ||
                   bc == BC_CLEAR_DEATH_NOTIFICATION) {
            struct binder_handle_cookie pc;
            memcpy(&pc, wbuf + wpos + 4, sizeof(pc));
            struct bhandle *h = bhandle_lookup(p, pc.handle);
            struct bnode *node = h ? bnode_by_id(h->node) : NULL;
            if (bc == BC_REQUEST_DEATH_NOTIFICATION) {
                fprintf(stderr, "binder: death-req from=%d domain=%d "
                        "handle=%u node=%lld owner=%d virt=%d alive=%d\n",
                        p->tgid, p->domain, pc.handle,
                        node ? (long long)node->id : -1LL,
                        node ? node->owner : -1,
                        node ? node->virt : -1, node ? node->alive : 0);
                if (node) {
                    struct bdeath *dr = calloc(1, sizeof(*dr));
                    dr->node = node->id;
                    dr->cookie = pc.cookie;
                    dr->next = p->deaths;
                    p->deaths = dr;
                    if (!node->alive) {
                        fprintf(stderr, "binder: BR_DEAD_BINDER -> %d "
                                "node=%lld reason=already-dead\n",
                                p->tgid, (long long)node->id);
                        unsigned char buf[12];
                        uint32_t br = BR_DEAD_BINDER;
                        memcpy(buf, &br, 4);
                        memcpy(buf + 4, &pc.cookie, 8);
                        bproc_queue_cmd(p, buf, sizeof(buf));
                    }
                }
            } else {
                struct bdeath **dp = &p->deaths;
                while (*dp) {
                    if ((*dp)->cookie == pc.cookie) {
                        struct bdeath *dead_dr = *dp;
                        *dp = dead_dr->next;
                        free(dead_dr);
                    } else dp = &(*dp)->next;
                }
                unsigned char buf[12];
                uint32_t br = BR_CLEAR_DEATH_NOTIFICATION_DONE;
                memcpy(buf, &br, 4);
                memcpy(buf + 4, &pc.cookie, 8);
                bproc_queue_cmd(p, buf, sizeof(buf));
            }
            adv = 4 + sizeof(pc);
        } else if (bc == BC_DEAD_BINDER_DONE) {
            adv = 12;
        } else if (bc == BC_ACQUIRE_RESULT) {
            adv = 8;
        } else {
            fprintf(g_log, "  binder: unknown BC %#x at %zu/%lld "
                    "pid %d, stopping; write:", bc, wpos,
                    (long long)wr.write_size, req->pid);
            for (size_t i = 0; i < (size_t)wr.write_size && i < 64; i++)
                fprintf(g_log, " %02x", wbuf[i]);
            fprintf(g_log, "\n");
            break;
        }
        if (adv == 0 || wpos + adv > (size_t)wr.write_size) break;
        wpos += adv;
    }
    free(wbuf);
    wr.write_consumed = wpos;
    /* Pending cmds/txns ride this read AFTER any BRs generated by
     * the write side, in kernel todo order (e.g. TRANSACTION_
     * COMPLETE then REPLY in one buffer when the reply is already
     * queued). Previously they were only appended when the write
     * generated nothing, splitting COMPLETE and REPLY across two
     * ioctls. */
    if (wr.read_size > 0 && rused <= (size_t)wr.read_size) {
        /* SPAWN_LOOPER only to a non-looper thread; pinned cmds
         * (COMPLETE etc.) only to their sending tid -- a looper
         * thread reading here (getAndExecuteCommand) must never
         * receive another thread's COMPLETE. */
        if (p->spawn_looper_pending &&
            !bthread_get(req->pid)->looper &&
            rused + 4 <= (size_t)wr.read_size) {
            uint32_t br = BR_SPAWN_LOOPER;
            memcpy(rbuf + rused, &br, 4);
            rused += 4;
            p->spawn_looper_pending = 0;
        }
        rused += binder_collect_cmds(p, req->pid, rbuf + rused,
                                     (size_t)wr.read_size - rused);
        if (binder_first_txn_for(p, req->pid)) {
            /* build via a temporary waiter shim for fd installation */
            struct bwaiter tmp;
            memset(&tmp, 0, sizeof(tmp));
            tmp.req = *req;
            tmp.tid = req->pid;
            tmp.tgid = t->tgid;
            tmp.domain = domain;
            struct btxn *txn = binder_first_txn_for(p, req->pid);
            size_t n = binder_build_txn_cmd(nfd, &tmp, p, txn,
                                            rbuf + rused,
                                            wr.read_size - rused);
            if (n > 0) {
                rused += n;
                binder_unlink_txn(p, txn);
                btxn_free(txn);
            }
        }
    }
    if (wr.read_size == 0) {
        /* Flush-only ioctl (libbinder talkWithDriver(false)):
         * read_buffer is 0 and nothing may be consumed. BRs
         * generated by the write side stay queued for the next
         * real read, like the kernel todo list. Reporting
         * read_consumed > 0 here made libbinder set mIn size
         * over a stale buffer and parse an old TRANSACTION_
         * COMPLETE in executeCommand context: "*** BAD COMMAND
         * -2147454458 received from Binder driver" twice per
         * service client process on device. */
        if (rused > 0) {
            bproc_queue_br_stream_tid(p, rbuf, rused, req->pid);
            fprintf(g_log, "  binder: read_size=0 flush by tid %d, "
                    "%zu BR bytes queued for that tid\n",
                    req->pid, rused);
        }
        wr.read_consumed = 0;
        child_write(req->pid, arg, &wr, sizeof(wr));
        free(rbuf);
        binder_update_readiness(p);
        respond(nfd, req, 0, 0, 0);
        /* A sync txn sent via flush already queued its REPLY
         * (registry) or will queue it (peer BC_REPLY): wake any
         * waiter of this proc that may take queued work now.
         * The sender itself reads next in talkWithDriver and
         * picks up COMPLETE+REPLY via ride-along. */
        binder_try_deliver(nfd, p);
        return;
    }
    if (rused > (size_t)wr.read_size) {
        /* Generated BRs overflow the guest read buffer: queue the
         * excess whole commands (pinned to this tid) for its next
         * read instead of splitting a command mid-stream at the
         * read_size byte boundary. */
        size_t pos = 0, fit = 0;
        while (pos + 4 <= rused) {
            uint32_t br;
            memcpy(&br, rbuf + pos, 4);
            size_t n = br_cmd_len(br);
            if (n == 0 || pos + n > rused) n = rused - pos;
            if (pos + n > (size_t)wr.read_size) break;
            pos += n;
            fit = pos;
        }
        if (fit == 0) fit = (size_t)wr.read_size; /* cannot happen:
            smallest BR is 4 and read_size > 0 here; keep bytes */
        if (fit < rused)
            bproc_queue_br_stream_tid(p, rbuf + fit, rused - fit,
                                      req->pid);
        rused = fit;
    }
    if (rused > 0) {
        binder_log_br_stream(req->pid, rbuf, rused);
        wr.read_consumed = rused;
        child_write(req->pid, wr.read_buffer, rbuf, rused);
        child_write(req->pid, arg, &wr, sizeof(wr));
        free(rbuf);
        binder_update_readiness(p);
        respond(nfd, req, 0, 0, 0);
        return;
    }
    free(rbuf);
    if (tracee_fd_nonblock(t, (int)req->data.args[0])) {
        wr.read_consumed = 0;
        child_write(req->pid, arg, &wr, sizeof(wr));
        binder_update_readiness(p);
        respond(nfd, req, 0, -EAGAIN, 0);
        return;
    }
    /* Block: defer this notification until work arrives. The guest
     * thread stays suspended in its ioctl; the supervisor loop keeps
     * serving everyone else. */
    wr.read_consumed = 0;
    child_write(req->pid, arg, &wr, sizeof(wr));
    struct bwaiter *w = calloc(1, sizeof(*w));
    w->req = *req;
    w->tid = req->pid;
    w->tgid = t->tgid;
    w->domain = domain;
    w->wr_addr = arg;
    w->read_buf = wr.read_buffer;
    w->read_size = wr.read_size;
    w->next = g_bwaiters;
    g_bwaiters = w;
    binder_drain(p); /* blocked in WRITE_READ: not poll-ready */
    fprintf(g_log, "  binder: tid %d blocked waiting (domain %d)\n",
            req->pid, domain);
}

/* Open fake binder device: an eventfd the supervisor signals when
 * work queues for this endpoint, so guest poll/epoll block when
 * idle (servicemanager Looper) and wake on transactions. mmap is
 * intercepted separately; read/write are EINVAL like the real
 * device. Reopen of same (proc,domain) dups the same eventfd, like
 * the kernel's single binder_proc per process. */
static int binder_open_fd(struct tracee *t, int domain, int flags) {
    struct bproc *p = bproc_get(t->tgid, domain, 1);
    p->alive = 1;
    (void)flags; /* O_NONBLOCK recorded per-fd by caller */
    if (p->event_fd < 0) {
        int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (fd < 0) return -errno;
        p->event_fd = fd;
        binder_update_readiness(p);
    }
    int fd = dup(p->event_fd);
    if (fd < 0) return -errno;
    fprintf(g_log, "  binder: open domain %d by %d%s\n", domain,
            t->tgid, (flags & O_NONBLOCK) ? " (nonblock)" : "");
    return fd;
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
    if (pc == PC_BINDER) {
        int domain = binder_domain_of(guest_abs);
        int fd = binder_open_fd(t, domain, flags);
        fprintf(g_log, "  openat(%s) -> binder shim domain %d\n",
                guest_abs, domain);
        if (fd < 0) respond(nfd, req, 0, fd, 0);
        else addfd_respond_kind(nfd, req, t, fd, flags, guest_abs,
                                FDK_BINDER, domain);
        return;
    }
    if (pc == PC_FAKE_FILE) {
        char buf[4096];
        size_t len = 0;
        const char *content = fake_file_content(guest_abs, buf, sizeof(buf),
                                                t, &len);
        if (!len) len = strlen(content);
        if (strstr(guest_abs, "cmdline") && strstr(guest_abs, "self"))
            len += 1; /* include NUL terminator */
        int kind = FDK_NORMAL;
        /* Only the write-then-read query files get special fds.
         * Everything else under /sys/fs/selinux/ (enforce, status,
         * class/<cls>/index, class/<cls>/perms/<perm>, policyvers)
         * is a plain fake file whose memfd content must be readable
         * as-is. Tagging those FDK_SELINUX_CONTEXT made the read
         * interceptor answer from the (empty) query response buffer
         * -> EOF, so libselinux class/perm discovery
         * (string_to_security_class/av_perm) failed and
         * selinux_check_access denied everything: real
         * servicemanager replied "SELinux denied." to listServices
         * and checkService returned an exception parcel. */
        if (!strcmp(guest_abs, "/sys/fs/selinux/access"))
            kind = FDK_SELINUX_ACCESS;
        else if (!strcmp(guest_abs, "/sys/fs/selinux/context") ||
                 !strcmp(guest_abs, "/sys/fs/selinux/create") ||
                 !strcmp(guest_abs, "/sys/fs/selinux/relabel") ||
                 !strcmp(guest_abs, "/sys/fs/selinux/user"))
            kind = FDK_SELINUX_CONTEXT;
        int fd = memfd_with_content("skernel-proc", content, len);
        if (!strncmp(guest_abs, "/sys/fs/selinux/", 16))
            fprintf(g_log, "  openat(%s) -> selinux fake kind=%d "
                    "len=%zu\n", guest_abs, kind, len);
        else
            fprintf(g_log, "  openat(%s) -> fake file\n", guest_abs);
        if (fd < 0) respond(nfd, req, 0, fd, 0);
        else addfd_respond_kind(nfd, req, t, fd, flags,
                                kind == FDK_NORMAL ? NULL : guest_abs,
                                kind, 0);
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
    /* HAL-loading opens are decisive for mapper discovery and
     * were invisible in the fix4 photo (buried in --log, DIAG
     * tail filled with startup openat spam). Mirror to stderr. */
    if (strstr(guest_abs, "vintf") || strstr(guest_abs, "manifest") ||
        strstr(guest_abs, "mapper") || strstr(guest_abs, "gralloc") ||
        strstr(guest_abs, "hwservice") || strstr(guest_abs, "selinux") ||
        strstr(guest_abs, "/lib64/hw/") || strstr(guest_abs, "/lib/hw/") ||
        strstr(guest_abs, ".qmg") || strstr(guest_abs, "PowerOn") ||
        strstr(guest_abs, "bootanimation") || strstr(guest_abs, "/efs/") ||
        strstr(guest_abs, "chameleon") || strstr(guest_abs, "/data/system/b2b") ||
        strstr(guest_abs, "/sys/class/lcd") ||
        strstr(guest_abs, "/sys/class/sec") ||
        strstr(guest_abs, "allocator") || strstr(guest_abs, ".jar") ||
        strstr(guest_abs, ".dex") || strstr(guest_abs, ".dm") ||
        strstr(guest_abs, "libart.so") ||
        strstr(guest_abs, "libopenjdk") ||
        strstr(guest_abs, "libjavacore") ||
        strstr(guest_abs, "libandroid_runtime"))
        fprintf(stderr, "skernel: hal-open pid=%d %s -> %s\n", req->pid, guest_abs,
                fd < 0 ? strerror(saved) : "ok");
    if (fd < 0) {
        respond(nfd, req, 0, -saved, 0);
        return;
    }
    fd = maybe_memfd(fd, guest_abs, flags);
    addfd_respond(nfd, req, t, fd, flags,
                  dirfd == MAGIC_DIRFD ? NULL : guest_abs);
}

/* fix65: guest rootfs has no init-created skeleton (/mnt/user,
 * /data/user, ...), so fs_prepare_dir("/mnt/user/0") in the
 * forkSystemServer child died mkdir ENOENT (Zygote.cpp:811,
 * MountEmulatedStorage). Create missing parent dirs of a host
 * path, but only inside g_rootfs, then let mkdirat retry. This
 * covers the whole fs_prepare_dir class (/mnt/pass_through/0,
 * /data/user/0, /data/system, ...) without seeding every dir. */
static void mkdir_parents_fix65(const char *host, const char *guest_abs) {
    size_t rl = strlen(g_rootfs);
    if (!rl || strncmp(host, g_rootfs, rl) || host[rl] != '/') return;
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", host);
    int made = 0;
    for (char *p = tmp + rl + 1; *p; p++) {
        if (*p != '/') continue;
        *p = 0;
        if (mkdir(tmp, 0755) == 0) made = 1;
        *p = '/';
    }
    if (made) {
        static int logged;
        if (!logged) {
            logged = 1;
            fprintf(stderr, "skernel: mkdir parents fix65 guest=%s\n",
                    guest_abs);
        }
        fprintf(g_log, "  mkdir parents fix65 guest=%s host=%s\n",
                guest_abs, host);
        fflush(g_log);
    }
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
    if (strstr(guest_abs, "vintf") || strstr(guest_abs, "manifest") ||
        strstr(guest_abs, "mapper") || strstr(guest_abs, "gralloc") ||
        strstr(guest_abs, "hwservice") || strstr(guest_abs, "selinux") ||
        strstr(guest_abs, "/lib64/hw/") || strstr(guest_abs, "/lib/hw/") ||
        strstr(guest_abs, ".qmg") || strstr(guest_abs, "PowerOn") ||
        strstr(guest_abs, "/efs/") || strstr(guest_abs, "chameleon"))
        fprintf(stderr, "skernel: hal-path %s %s pc=%d\n",
                syscall_name(nr), guest_abs, (int)pc);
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
    /* fix56: /proc/self/fd/<n> readlink must answer in the guest
     * namespace. Real target leaks host paths (/data/data/.../
     * rootfs/..., /memfd:skernel-props, anon_inode:[eventfd] for
     * binder), which nativeForkSystemServer's FileDescriptorInfo
     * allowlist rejects; the fd record holds the guest path the
     * fd was opened as (/dev/binder, /dev/__properties__,
     * /dev/socket/zygote, rootfs guest path). No record (stdio,
     * passthrough opens) -> real readlink. */
    if (nr == __NR_readlinkat && !strncmp(guest_abs, "/proc/", 6)) {
        const char *p = guest_abs + 6;
        if (!strncmp(p, "self/fd/", 8)) p += 8;
        else if (!strncmp(p, "thread-self/fd/", 15)) p += 15;
        else {
            char *end = NULL;
            long pid = strtol(p, &end, 10);
            if (end && pid == t->tgid && !strncmp(end, "/fd/", 4))
                p = end + 4;
            else p = NULL;
        }
        if (!p && path[0] >= '0' && path[0] <= '9' &&
            dirfd != AT_FDCWD) {
            /* relative readlinkat(<dirfd>, "4") where dirfd is an
             * opened /proc/self/fd (passthrough open, no record):
             * identify it via the real fd target */
            char lp[64], tgt[PATH_MAX];
            snprintf(lp, sizeof(lp), "/proc/%d/fd/%d", t->tgid, dirfd);
            ssize_t m = readlink(lp, tgt, sizeof(tgt) - 1);
            if (m > 0) {
                tgt[m] = 0;
                size_t tl = strlen(tgt);
                if (tl >= 3 && !strcmp(tgt + tl - 3, "/fd"))
                    p = path;
            }
        }
        if (p && *p >= '0' && *p <= '9') {
            int fdnum = atoi(p);
            const char *fp = tracee_fd_path(t, fdnum);
            /* fix59: tombstone only answers while the real fd is
             * gone; if the number was reused by a passthrough
             * open (no record), fall through to real readlink. */
            if (fp && tracee_fd_kind(t, fdnum, NULL) == FDK_TOMBSTONE) {
                int sfd = pidfd_getfd_from(t->tgid, fdnum);
                if (sfd >= 0) { close(sfd); fp = NULL; }
            }
            if (!fp || !fp[0]) {
                /* fix60: inherited fd with no record (sh script
                 * fd10 in app_process): real readlink leaks the
                 * host rootfs path, which the zygote allowlist
                 * rejects. Translate host rootfs prefix back to
                 * the guest path; other host paths answer
                 * /dev/null. p7-test also closes inherited fds,
                 * this is defense in depth. */
                char lp[64], tgt[PATH_MAX];
                static char guest_tgt[PATH_MAX];
                snprintf(lp, sizeof(lp), "/proc/%d/fd/%d",
                         t->tgid, fdnum);
                ssize_t m = readlink(lp, tgt, sizeof(tgt) - 1);
                if (m <= 0) {
                    /* fix62: fd already closed (inherited script
                     * fd10 after close_inherited_fds): answer the
                     * allowlisted /dev/null, not ENOENT/guest path. */
                    snprintf(guest_tgt, sizeof(guest_tgt), "/dev/null");
                    fp = guest_tgt;
                    fprintf(g_log, "  readlink fd fix62 pid=%d fd=%d "
                            "closed -> /dev/null\n", t->tgid, fdnum);
                } else {
                    tgt[m] = 0;
                    size_t rl = strlen(g_rootfs);
                    if (rl && !strncmp(tgt, g_rootfs, rl) &&
                        tgt[rl] == '/') {
                        /* fix62: guest rootfs path (e.g.
                         * /system/bin/p7-test) is NOT in the zygote
                         * fd allowlist either (fix61); answer
                         * /dev/null for record-less inherited fds. */
                        snprintf(guest_tgt, sizeof(guest_tgt),
                                 "/dev/null");
                        fprintf(g_log, "  readlink fd fix62 pid=%d "
                                "fd=%d guest=%s -> /dev/null\n",
                                t->tgid, fdnum, tgt + rl);
                    } else if (!strncmp(tgt, "pipe:", 5) ||
                             !strncmp(tgt, "anon_inode:", 11)) {
                        /* fix63: forkSystemServer fd scan died
                         * "Unsupported st_mode for FD 49: FIFO"
                         * (a live pipe, e.g. Looper wake pipe, no
                         * fd record). Its readlink pipe:[ino] is
                         * not allowlisted either; answer /dev/null
                         * like the tombstones. Socket readlinks are
                         * left alone (allowlist uses getsockname). */
                        snprintf(guest_tgt, sizeof(guest_tgt),
                                 "/dev/null");
                        fprintf(g_log, "  readlink fd fix63 pid=%d "
                                "fd=%d %s -> /dev/null\n",
                                t->tgid, fdnum, tgt);
                    } else if (tgt[0] == '/' &&
                             strncmp(tgt, "/dev/", 5) &&
                             strncmp(tgt, "/proc/", 6) &&
                             strncmp(tgt, "/sys/", 5))
                        snprintf(guest_tgt, sizeof(guest_tgt),
                                 "/dev/null");
                    else
                        snprintf(guest_tgt, sizeof(guest_tgt),
                                 "%s", tgt);
                    fp = guest_tgt;
                }
            }
            if (fp && fp[0]) {
                size_t cap = req->data.args[3];
                size_t n = strlen(fp);
                if (n > cap) n = cap;
                /* fix58: no per-call stderr log here; linker does
                 * this per library and the pipe->UI stream stalls
                 * the guest (fix57 run watchdog-killed in dalvikvm). */
                if (child_write(req->pid, req->data.args[2], fp, n) < 0)
                    respond(nfd, req, 0, -EFAULT, 0);
                else
                    respond(nfd, req, n, 0, 0);
                return;
            }
        }
    }
    if (pc == PC_PASSTHROUGH || pc == PC_PROPS || pc == PC_FAKE_FILE ||
        pc == PC_BINDER) {
        if (pc == PC_PASSTHROUGH) { respond_continue(nfd, req); return; }
        /* stat/access on fake/props/binder */
        if (nr == __NR_faccessat || nr == __NR_faccessat2) {
            respond(nfd, req, 0, 0, 0);
            return;
        }
        if (nr == __NR_newfstatat || nr == __NR_statx) {
            /* stat our own /dev/null as template, adjust mode */
            struct stat st;
            stat("/dev/null", &st);
            st.st_mode = pc == PC_BINDER ? (S_IFCHR | 0666)
                                         : (S_IFREG | 0444);
            st.st_rdev = pc == PC_BINDER ? makedev(10, 235) : 0;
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
                stx.stx_mode = pc == PC_BINDER ? (S_IFCHR | 0666)
                                               : (S_IFREG | 0444);
                stx.stx_rdev_major = pc == PC_BINDER ? 10 : 0;
                stx.stx_rdev_minor = pc == PC_BINDER ? 235 : 0;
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
        if (mkdir(host, (mode_t)req->data.args[2]) < 0) {
            err = -errno;
            if (err == -ENOENT) {
                mkdir_parents_fix65(host, guest_abs);
                if (mkdir(host, (mode_t)req->data.args[2]) == 0)
                    err = 0;
                else
                    err = -errno;
            }
        }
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
         * never changes. Identity answers above stay consistent.
         * fix66: on device these never reach here -- host
         * untrusted_app seccomp errnos setgroups ENOSYS first
         * (Zygote.cpp:573), so crash_handler.c interposes the
         * family in the preload; this stays as defense for
         * direct-syscall callers. Log once. */
        {
            static int logged;
            if (!logged) {
                logged = 1;
                fprintf(stderr, "skernel: fake identity nr=%d "
                        "pid=%d fix66\n", nr, req->pid);
                fprintf(g_log, "skernel: fake identity nr=%d "
                        "pid=%d fix66\n", nr, req->pid);
                fflush(g_log);
            }
        }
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
    case __NR_prctl:
        /* fix64: forkSystemServer child died
         * prctl(PR_CAPBSET_DROP,0) EPERM (Zygote.cpp:706);
         * app has no CAP_SETPCAP. Fake DROP only: guest
         * SpecializeCommon loops CAPBSET_READ/DROP and ends
         * when READ fails, so READ (and every other prctl:
         * SET_NAME, SET_VMA, ...) must run for real via
         * respond_continue in the caller. Preload interposer
         * in crash_handler.c fakes the libc path; this is
         * defense for direct-syscall callers. Log once. */
        if (req->data.args[0] == PR_CAPBSET_DROP) {
            static int logged;
            if (!logged) {
                logged = 1;
                fprintf(stderr, "skernel: fake prctl CAPBSET_DROP "
                        "cap=%llu pid=%d fix64\n",
                        (unsigned long long)req->data.args[1],
                        req->pid);
                fprintf(g_log, "skernel: fake prctl CAPBSET_DROP "
                        "cap=%llu pid=%d fix64\n",
                        (unsigned long long)req->data.args[1],
                        req->pid);
                fflush(g_log);
            }
            respond(nfd, req, 0, 0, 0);
            return 1;
        }
        if (req->data.args[0] == PR_SET_SECCOMP) {
            /* fix66: guest SpecializeCommon installs the system
             * seccomp filter after setresgid; a real guest
             * filter would errno/trap syscalls the supervisor
             * must notify-intercept. Preload prctl interposer
             * fakes the libc path; defense for direct syscall. */
            static int logged;
            if (!logged) {
                logged = 1;
                fprintf(stderr, "skernel: fake prctl "
                        "PR_SET_SECCOMP pid=%d fix66\n", req->pid);
                fprintf(g_log, "skernel: fake prctl "
                        "PR_SET_SECCOMP pid=%d fix66\n", req->pid);
                fflush(g_log);
            }
            respond(nfd, req, 0, 0, 0);
            return 1;
        }
        return 0;
    case __NR_unshare:
        /* fix51: zygote nativeInitNativeState unshare(CLONE_NEWNS)
         * then mount MS_SLAVE; app domain cannot create namespaces
         * (EPERM) and FatalErrors. Guest mount namespace is already
         * virtual (supervisor path translation), so fake success. */
        fprintf(stderr, "skernel: fake unshare(flags=0x%llx) pid=%d fix51\n",
                (unsigned long long)req->data.args[0], req->pid);
        fprintf(g_log, "skernel: fake unshare(flags=0x%llx) pid=%d\n",
                (unsigned long long)req->data.args[0], req->pid);
        fflush(g_log);
        respond(nfd, req, 0, 0, 0);
        return 1;
    case __NR_mount: {
        char src[256] = "?", tgt[256] = "?", fst[64] = "?";
        if (req->data.args[0])
            child_read_str(req->pid, req->data.args[0], src, sizeof(src));
        if (req->data.args[1])
            child_read_str(req->pid, req->data.args[1], tgt, sizeof(tgt));
        if (req->data.args[2])
            child_read_str(req->pid, req->data.args[2], fst, sizeof(fst));
        fprintf(stderr,
                "skernel: fake mount(src=%s tgt=%s fstype=%s flags=0x%llx) pid=%d fix51\n",
                src, tgt, fst,
                (unsigned long long)req->data.args[3], req->pid);
        fprintf(g_log,
                "skernel: fake mount(src=%s tgt=%s fstype=%s flags=0x%llx) pid=%d\n",
                src, tgt, fst,
                (unsigned long long)req->data.args[3], req->pid);
        fflush(g_log);
        respond(nfd, req, 0, 0, 0);
        return 1;
    }
    case __NR_umount2:
    case __NR_setns:
    case __NR_chroot:
        /* Same virtual-namespace lie as unshare/mount above. */
        fprintf(stderr, "skernel: fake %s pid=%d fix51\n",
                nr == __NR_umount2 ? "umount2" :
                nr == __NR_setns ? "setns" : "chroot", req->pid);
        fprintf(g_log, "skernel: fake %s pid=%d\n",
                nr == __NR_umount2 ? "umount2" :
                nr == __NR_setns ? "setns" : "chroot", req->pid);
        fflush(g_log);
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

/* --- unix sockets: translate guest paths, fake logd sink ----------
 * Without this, guest connect("/dev/socket/logdw") reaches the HOST
 * logd (fd 4 writev loop in the P3 hang: liblog logging
 * "Waited for servicemanager.ready..." to the Motorola logd), and
 * connect("/dev/socket/property_service") would talk to host init.
 * The supervisor performs connect/bind itself on a pidfd_getfd dup
 * of the guest socket (same underlying socket) with the path
 * rewritten into the rootfs. /dev/socket/logdw{,r} is served by a
 * supervisor sink listener inside the rootfs that accepts and
 * discards: guest has no logd yet, and liblog must not loop. */
/* Runtime property update (props section below): returns 1 if the
 * prop existed in the area and was updated in place. */
static int prop_update_runtime(const char *name, const char *value);

/* Spin detector: per-(pid,syscall) counts over a window of
 * notifications. The servicemanager spin on device (117k notifies
 * in 2s, claim never logged) was invisible because repeated log
 * lines are suppressed and stderr progress skips sched_yield; this
 * report names the spinning pid/syscall/args every 10k notifies. */
struct spin_ent { pid_t pid; int nr; long count; uint64_t a[3]; };
static struct spin_ent g_spin[512];
static long g_spin_window;
static void spin_note(pid_t pid, int nr, const uint64_t *args) {
    g_spin_window++;
    for (int i = 0; i < 512; i++) {
        if (g_spin[i].count && g_spin[i].pid == pid &&
            g_spin[i].nr == nr) {
            g_spin[i].count++;
            return;
        }
        if (!g_spin[i].count) {
            g_spin[i].pid = pid;
            g_spin[i].nr = nr;
            g_spin[i].count = 1;
            g_spin[i].a[0] = args[0];
            g_spin[i].a[1] = args[1];
            g_spin[i].a[2] = args[2];
            return;
        }
    }
}
static void spin_report(const char *why) {
    if (!g_spin_window) return;
    fprintf(stderr, "skernel: spin report (%s, %ld notifies):\n",
            why, g_spin_window);
    fprintf(g_log, "  spin report (%s, %ld notifies):\n",
            why, g_spin_window);
    for (int rank = 0; rank < 6; rank++) {
        int best = -1;
        for (int i = 0; i < 512; i++)
            if (g_spin[i].count &&
                (best < 0 || g_spin[i].count > g_spin[best].count))
                best = i;
        if (best < 0) break;
        fprintf(stderr, "skernel:   pid %d %s(nr%d) x%ld args %#llx %#llx %#llx\n",
                g_spin[best].pid, syscall_name(g_spin[best].nr),
                g_spin[best].nr,
                g_spin[best].count,
                (unsigned long long)g_spin[best].a[0],
                (unsigned long long)g_spin[best].a[1],
                (unsigned long long)g_spin[best].a[2]);
        fprintf(g_log, "  spin: pid %d %s(nr%d) x%ld args %#llx %#llx %#llx\n",
                g_spin[best].pid, syscall_name(g_spin[best].nr),
                g_spin[best].nr,
                g_spin[best].count,
                (unsigned long long)g_spin[best].a[0],
                (unsigned long long)g_spin[best].a[1],
                (unsigned long long)g_spin[best].a[2]);
        g_spin[best].count = 0;
    }
    memset(g_spin, 0, sizeof(g_spin));
    g_spin_window = 0;
    fflush(g_log);
}

/* Guest unix sockets live in the ABSTRACT namespace, named
 * "\0skernel-<supervisor-pid>-<guest-abs-path>". Filesystem
 * sockets under the rootfs worked in the VM but connect() got
 * ENOENT on device (shell domain sock_file creation in
 * /data/local/tmp is SELinux-restricted; bind failed silently).
 * Abstract sockets need no file and no sock_file permission.
 * The supervisor performs guest connect/bind itself, so both
 * sides compute the same name from the supervisor pid. */
static socklen_t guest_abstract_addr(struct sockaddr_un *un,
                                     const char *guest_abs) {
    memset(un, 0, sizeof(*un));
    un->sun_family = AF_UNIX;
    int n = snprintf(un->sun_path + 1, sizeof(un->sun_path) - 1,
                     "skernel-%d-%s", (int)getpid(), guest_abs);
    if (n < 0) n = 0;
    if (n > (int)sizeof(un->sun_path) - 1)
        n = (int)sizeof(un->sun_path) - 1;
    return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
}

static int g_logdw_listen = -1;
static int g_logdw_clients[32];
static void logdw_sink_setup(void) {
    for (int i = 0; i < 32; i++) g_logdw_clients[i] = -1;
    int s = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s < 0) {
        fprintf(stderr, "skernel: logdw sink socket: %s\n",
                strerror(errno));
        return;
    }
    struct sockaddr_un un;
    socklen_t alen = guest_abstract_addr(&un, "/dev/socket/logdw");
    if (bind(s, (struct sockaddr *)&un, alen) < 0) {
        fprintf(stderr, "skernel: logdw sink bind abstract: %s\n",
                strerror(errno));
        close(s);
        return;
    }
    fprintf(stderr, "skernel: logdw sink listening (abstract)\n");
    g_logdw_listen = s; /* datagram: recv in supervise loop discards */
}
static void logdw_sink_drain(void) {
    if (g_logdw_listen < 0) return;
    /* Guest logd packets: struct log_msg header (len u16, hdr_size
     * u16, pid/tid/sec/nsec s32, lid/uid u32 = 28 bytes in current
     * liblog, hdr_size says where payload starts), payload is
     * priority byte + tag NUL + message NUL. Surface it: daemon
     * LOG(ERROR) lines (e.g. servicemanager failing to become
     * context manager) were previously discarded unseen. */
    unsigned char buf[8192];
    ssize_t n;
    while ((n = recv(g_logdw_listen, buf, sizeof(buf),
                     MSG_DONTWAIT)) > 0) {
        if (n < 4) continue;
        uint16_t hdr_size;
        memcpy(&hdr_size, buf + 2, 2);
        /* Two header shapes reach logdw: log_msg (28B, hdr_size
         * field valid) and legacy logger_entry (20B, bytes 2-3 are
         * padding). Guest liblog variants differ; servicemanager
         * packets parsed at 28 landed mid-message (garbled tag).
         * Pick the offset whose payload looks like prio+tag. */
        if (hdr_size < 20 || hdr_size >= n) {
            hdr_size = 0;
            for (int cand = 28; cand >= 20; cand -= 8) {
                if (cand >= n) continue;
                unsigned char pr = buf[cand];
                if (pr >= 2 && pr <= 7 && buf[cand + 1] >= 32 &&
                    buf[cand + 1] < 127) { hdr_size = cand; break; }
            }
            if (!hdr_size) continue;
        }
        int32_t pid = 0, tid = 0;
        memcpy(&pid, buf + 4, 4);
        memcpy(&tid, buf + 8, 4);
        const unsigned char *pl = buf + hdr_size;
        size_t plen = n - hdr_size;
        int prio = pl[0];
        const char *tag = (const char *)pl + 1;
        size_t taglen = strnlen(tag, plen - 1);
        const char *msg = tag + taglen + 1;
        size_t msglen = (size_t)(pl + plen - (const unsigned char *)msg);
        if ((ssize_t)msglen < 0) msglen = 0;
        msglen = strnlen(msg, msglen);
        const char *pname = prio == 2 ? "V" : prio == 3 ? "D" :
            prio == 4 ? "I" : prio == 5 ? "W" : prio == 6 ? "E" :
            prio == 7 ? "F" : "?";
        fprintf(g_log, "  guestlog %s/%.*s (%d/%d): %.*s\n", pname,
                (int)taglen, tag, pid, tid, (int)msglen, msg);
        /* W/E/F always; INFO too for HAL-loading tags/messages --
         * libhidl's "Passthrough lookup opened ..." and libvintf
         * manifest notes are ALOGI and were invisible in the P5a
         * mapper hunt (only the LOG_FATAL showed). */
        char tagbuf[128], msgbuf[1024];
        snprintf(tagbuf, sizeof(tagbuf), "%.*s", (int)taglen, tag);
        snprintf(msgbuf, sizeof(msgbuf), "%.*s", (int)msglen, msg);
        int hal_log = (prio >= 3 &&
             strcasestr(tagbuf, "BootAnimation")) || (prio >= 4 &&
            (strcasestr(tagbuf, "mapper") || strcasestr(tagbuf, "hidl") ||
             strcasestr(tagbuf, "vintf") || strcasestr(tagbuf, "gralloc") ||
             strcasestr(msgbuf, "passthrough") ||
             strcasestr(msgbuf, "dlopen") || strcasestr(msgbuf, "mapper") ||
             strcasestr(msgbuf, "manifest") ||
             strcasestr(msgbuf, "transport") ||
             strcasestr(msgbuf, "hwservicemanager") ||
             strcasestr(msgbuf, "waited") ||
             strcasestr(msgbuf, "could not") ||
             strcasestr(msgbuf, "missing") ||
             /* P6: bootanimation logs its whole state machine at
              * INFO under BootAnimation; invisible in photo. */
             strcasestr(tagbuf, "BootAnimation") ||
             strcasestr(msgbuf, "BootAnimation") ||
             strcasestr(msgbuf, "bootanim") ||
             /* P7: ART/app_process state at INFO under these tags;
              * abilist failure was log-only and invisible. */
             strcasestr(tagbuf, "AndroidRuntime") ||
             strcasestr(tagbuf, "dalvikvm") ||
             strcasestr(tagbuf, "nativeloader") ||
             strcasestr(tagbuf, "nativebridge") ||
             strcasestr(tagbuf, "app_process") ||
             strcasestr(msgbuf, "abilist") ||
             strcasestr(msgbuf, "RuntimeInit") ||
             strcasestr(msgbuf, "class not found") ||
             strcasestr(msgbuf, "Unable to determine ABI") ||
             strcasestr(tagbuf, "JNIHelp") ||
             strcasestr(tagbuf, "ziparchive") ||
             strcasestr(msgbuf, "LoadNativeLibrary") ||
             strcasestr(msgbuf, "namespace") ||
             /* P7 fix79: SystemServer bootstrap logs at INFO under
              * these tags; child died ~1s after ProcessState with
              * the reason invisible (only W/E/F mirrored). */
             strcasestr(tagbuf, "SystemServer") ||
             strcasestr(tagbuf, "SystemServiceManager") ||
             strcasestr(tagbuf, "Installer") ||
             strcasestr(tagbuf, "ActivityManager") ||
             strcasestr(tagbuf, "PackageManager") ||
             strcasestr(tagbuf, "PowerManager") ||
             strcasestr(tagbuf, "DisplayManager") ||
             strcasestr(tagbuf, "Watchdog") ||
             strcasestr(tagbuf, "ServiceManager") ||
             strcasestr(tagbuf, "installd") ||
             strcasestr(tagbuf, "system_server") ||
             strcasestr(msgbuf, "boot_progress") ||
             strcasestr(msgbuf, "Entering the Android system server")));
        if (prio >= 5 || hal_log)
            fprintf(stderr, "guestlog %s/%.*s (%d): %.*s\n", pname,
                    (int)taglen, tag, pid, (int)msglen, msg);
    }
    fflush(g_log);
}

/* Fake property_service: guest property_set() connects to
 * /dev/socket/property_service (rewritten into rootfs). Without a
 * listener it fails ENOENT -- servicemanager sets
 * servicemanager.ready itself, daemons set init.svc.* etc.
 * Protocol: v1 PROP_MSG_SETPROP=1 {u32 cmd; char name[32];
 * char value[92]} no reply; v2 PROP_MSG_SETPROP2=0x00020001
 * {u32 cmd; u32 name_len; name; u32 value_len; value} -- lens
 * EXCLUDE the NUL and each len precedes its string (bionic
 * SocketWriter::WriteString, verified by disassembling guest
 * libc; writev of 5 iovecs on device). Reply s32 result. We
 * advertise version 2 in props. NOTE: an earlier parser assumed
 * {cmd, name_len, value_len, name, value}; it read the first 4
 * name bytes as value_len and waited forever for bytes that
 * never come (external setprop hang, recvfrom MSG_WAITALL). */
static int g_prop_listen = -1;
static void prop_service_setup(void) {
    int s = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s < 0) {
        fprintf(stderr, "skernel: property_service socket: %s\n",
                strerror(errno));
        return;
    }
    struct sockaddr_un un;
    socklen_t alen = guest_abstract_addr(
        &un, "/dev/socket/property_service");
    if (bind(s, (struct sockaddr *)&un, alen) < 0 ||
        listen(s, 128) < 0) {
        fprintf(stderr, "skernel: property_service bind/listen "
                "abstract: %s\n", strerror(errno));
        close(s);
        return;
    }
    fprintf(stderr, "skernel: property_service listening (abstract)\n");
    g_prop_listen = s;
}
/* fix53: init sockets for the guest zygote. Real init creates
 * /dev/socket/zygote + usap_pool_primary (init.zygote64.rc:
 * stream 660 root system), binds, listens and passes the fds
 * via ANDROID_SOCKET_zygote / ANDROID_SOCKET_usap_pool_primary
 * env. Fix52 device log: preload complete, mount faked, then
 * ZygoteServer.createManagedSocketFromInitSocket died listen
 * ENOTSOCK on fd 29 -- the host app env leaks the HOST zygote's
 * ANDROID_SOCKET_zygote=29, which in the guest is a non-socket.
 * Supervisor plays init: create both stream sockets bound to
 * the guest abstract names (so a later guest connect to
 * /dev/socket/zygote, translated by handle_unix_socket_op,
 * reaches this listener), listen, move to high fds without
 * CLOEXEC so they survive fork + guest execve (close_cloexec_fds
 * only closes FD_CLOEXEC), and hand the numbers to the guest
 * via env in child_run. Supervisor keeps its copies bound for
 * the session, so a second zygote attempt in the same run
 * reuses the same listener; it never accepts -- the guest
 * zygote does. */
static int g_zygote_sock_fd = -1;
static int g_usap_sock_fd = -1;
static int make_init_socket(const char *guest_path) {
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) {
        fprintf(stderr, "skernel: init socket %s: %s\n",
                guest_path, strerror(errno));
        return -1;
    }
    struct sockaddr_un un;
    socklen_t alen = guest_abstract_addr(&un, guest_path);
    if (bind(s, (struct sockaddr *)&un, alen) < 0 ||
        listen(s, 128) < 0) {
        fprintf(stderr, "skernel: init socket %s bind/listen: %s\n",
                guest_path, strerror(errno));
        close(s);
        return -1;
    }
    /* High fd: guest fd allocation (props, binder eventfds,
     * libraries) stays low; 190+ will not collide, and being
     * occupied from the start the kernel never reuses it. */
    int hi = fcntl(s, F_DUPFD, 190);
    if (hi < 0) {
        fprintf(stderr, "skernel: init socket %s dupfd: %s\n",
                guest_path, strerror(errno));
        close(s);
        return -1;
    }
    close(s);
    fprintf(stderr,
            "skernel: init socket %s fd=%d abstract=%s fix88 backlog=128\n",
            guest_path, hi, un.sun_path + 1);
    return hi;
}
static void zygote_sockets_setup(void) {
    g_zygote_sock_fd = make_init_socket("/dev/socket/zygote");
    g_usap_sock_fd = make_init_socket("/dev/socket/usap_pool_primary");
}
/* Pending property_service clients: the guest's write() is itself
 * a seccomp notification, so data may not have arrived when we
 * accept; keep clients across supervisor iterations and process
 * when a full message lands (closing early gave guest SIGPIPE). */
struct prop_client { int fd; unsigned char buf[1024]; size_t used; };
static struct prop_client g_prop_clients[16];
static void prop_client_process(struct prop_client *cl) {
    unsigned char *buf = cl->buf;
    size_t used = cl->used;
    if (used < 4) return;
    uint32_t cmd;
    memcpy(&cmd, buf, 4);
    fprintf(g_log, "  property_service: msg cmd=%#x bytes=%zu\n",
            cmd, used);
    char name[256] = "", value[512] = "";
    int is_v2 = cmd == 0x00020001U;
    if (cmd == 1 && used >= 4 + 32) {
        snprintf(name, sizeof(name), "%.31s", buf + 4);
        if (used > 4 + 32)
            snprintf(value, sizeof(value), "%.91s", buf + 36);
    } else if (is_v2 && used >= 8) {
        /* {cmd, name_len, name, value_len, value}, no NULs */
        uint32_t nl, vl;
        memcpy(&nl, buf + 4, 4);
        if (nl > 255) nl = 255;
        if (8 + nl <= used) {
            memcpy(name, buf + 8, nl);
            name[nl] = 0;
        }
        if (8 + nl + 4 <= used) {
            memcpy(&vl, buf + 8 + nl, 4);
            if (vl > 511) vl = 511;
            if (12 + nl + vl <= used) {
                memcpy(value, buf + 12 + nl, vl);
                value[vl] = 0;
            }
        }
    }
    if (name[0]) {
        int updated = prop_update_runtime(name, value);
        fprintf(g_log, "  property_service: setprop %s=%s (%s)\n",
                name, value,
                updated ? "updated in area" : "not in area, acked only");
        fprintf(stderr, "skernel: setprop %s=%s (%s)\n", name, value,
                updated ? "updated" : "acked only");
        fflush(g_log);
    }
    if (is_v2) {
        int32_t result = 0;
        ssize_t w = write(cl->fd, &result, 4);
        fprintf(g_log, "  property_service: ack result=0 "
                "write=%zd%s\n", w,
                w == 4 ? "" : strerror(errno));
        fflush(g_log);
    }
}
static int prop_client_complete(struct prop_client *cl) {
    if (cl->used < 4) return 0;
    uint32_t cmd;
    memcpy(&cmd, cl->buf, 4);
    if (cmd == 1) return cl->used >= 4 + 32 + 92;
    if (cmd == 0x00020001U) {
        /* {cmd, name_len, name, value_len, value}, no NULs */
        if (cl->used < 8) return 0;
        uint32_t nl, vl;
        memcpy(&nl, cl->buf + 4, 4);
        if (nl > 255) return 1; /* invalid: process/log, close */
        if (cl->used < 8 + nl + 4) return 0;
        memcpy(&vl, cl->buf + 8 + nl, 4);
        if (vl > 511) return 1;
        return cl->used >= 12 + nl + vl;
    }
    return 1; /* unknown cmd: process/log and close */
}
static void prop_service_poll(void) {
    if (g_prop_listen < 0) return;
    for (;;) {
        int c = accept4(g_prop_listen, NULL, NULL,
                        SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (c < 0) break;
        fprintf(g_log, "  property_service: accept fd=%d\n", c);
        fflush(g_log);
        int placed = 0;
        for (int i = 0; i < 16; i++)
            if (!g_prop_clients[i].fd) {
                g_prop_clients[i].fd = c;
                g_prop_clients[i].used = 0;
                placed = 1;
                break;
            }
        if (!placed) close(c);
    }
    for (int i = 0; i < 16; i++) {
        struct prop_client *cl = &g_prop_clients[i];
        if (!cl->fd) continue;
        ssize_t n = read(cl->fd, cl->buf + cl->used,
                         sizeof(cl->buf) - cl->used);
        if (n > 0) cl->used += n;
        if (prop_client_complete(cl)) {
            prop_client_process(cl);
            close(cl->fd);
            cl->fd = 0;
            cl->used = 0;
        } else if (n == 0) {
            if (cl->used) prop_client_process(cl);
            close(cl->fd);
            cl->fd = 0;
            cl->used = 0;
        }
        /* n<0 EAGAIN: wait for guest write notify to execute */
    }
}

/* fix68: known init/reserved socket names. Guest ZygoteProcess
 * uses LocalSocketAddress("zygote", RESERVED) (proven in guest
 * framework dex) -> libcutils socket_local_client_connect builds
 * filesystem path /dev/socket/zygote ("/dev/socket/" string in
 * guest libcutils), which the translation below already mapped
 * to the supervisor abstract listener held since fix53. Yet the
 * fix67 system_server child got ECONNREFUSED retrying for 30s:
 * that is the errno for an ABSTRACT name with no listener
 * (filesystem path with no listener is ENOENT, verified), so the
 * connect never reached the translated listener -- either it
 * arrived as an abstract name (old code: respond_continue into
 * the HOST abstract namespace, where "zygote" has no listener)
 * or sockaddr read failed (old code: respond_continue onto the
 * HOST /dev/socket/zygote). Fix68: translate abstract connects
 * for known reserved names to the guest listener, never leak a
 * failed-read connect to the host, and log every /dev/socket
 * connect/bind result to stderr (g_log is a file on device, so
 * the fix67 log could not show which path was taken). */
static const char *const g_reserved_sockets[] = {
    "zygote", "zygote_secondary", "usap_pool_primary",
    "usap_pool_secondary", "webview_zygote", "logdw", "logdwr",
    "property_service", "heapprofd", NULL
};
static int g_unix_log_count;
static void handle_unix_socket_op(int nfd, struct seccomp_notif *req,
                                  struct tracee *t, int is_bind) {
    struct sockaddr_un un;
    memset(&un, 0, sizeof(un));
    size_t len = req->data.args[2];
    if (len > sizeof(un)) len = sizeof(un);
    if (len < sizeof(sa_family_t) ||
        child_read(req->pid, req->data.args[1], &un, len) < 0) {
        fprintf(stderr,
                "skernel: unix %s fix88 pid=%d sockaddr read failed "
                "len=%zu -> ECONNREFUSED (not leaked to host)\n",
                is_bind ? "bind" : "connect", req->pid, len);
        respond(nfd, req, 0, -ECONNREFUSED, 0);
        return;
    }
    char guest_abs[PATH_MAX];
    if (un.sun_family != AF_UNIX) {
        respond_continue(nfd, req);
        return;
    }
    if (un.sun_path[0] == '\0') {
        /* abstract name, bounded by addrlen, not NUL-terminated */
        char name[sizeof(un.sun_path)];
        size_t nlen = len > offsetof(struct sockaddr_un, sun_path) + 1
            ? len - offsetof(struct sockaddr_un, sun_path) - 1 : 0;
        if (nlen >= sizeof(name)) nlen = sizeof(name) - 1;
        memcpy(name, un.sun_path + 1, nlen);
        name[nlen] = 0;
        int known = 0;
        for (int i = 0; g_reserved_sockets[i]; i++)
            if (!strcmp(name, g_reserved_sockets[i])) known = 1;
        if (!known) {
            fprintf(g_log, "  unix: abstract %s @%s -> host namespace\n",
                    is_bind ? "bind" : "connect", name);
            if (g_unix_log_count < 10) {
                g_unix_log_count++;
                fprintf(stderr,
                        "skernel: unix %s fix88 pid=%d abstract @%s "
                        "-> host namespace (unknown name)\n",
                        is_bind ? "bind" : "connect", req->pid, name);
            }
            respond_continue(nfd, req);
            return;
        }
        snprintf(guest_abs, sizeof(guest_abs), "/dev/socket/%s", name);
        fprintf(stderr,
                "skernel: unix %s fix88 pid=%d abstract @%s "
                "translated to %s\n",
                is_bind ? "bind" : "connect", req->pid, name,
                guest_abs);
    } else {
        un.sun_path[sizeof(un.sun_path) - 1] = 0;
        normalize_guest(t->cwd, un.sun_path, guest_abs,
                        sizeof(guest_abs));
    }
    /* fix79: guest is zygote64_32 (ro.zygote=zygote64_32,
     * abilist32 non-empty). ZygoteInit.handleSystemServerProcess
     * in the system_server child calls hasSecondZygote(abiList64)
     * (ro.product.cpu.abilist != "arm64-v8a" -> true) then
     * waitForSecondaryZygote("zygote") ->
     * ZygoteProcess.waitForConnectionToZygote("zygote_secondary")
     * (proven in guest framework dex). There is no secondary
     * (32-bit) zygote here -- only the primary guest zygote
     * listening on the fix53 init socket -- so the fix69 child
     * looped ECONNREFUSED on /dev/socket/zygote_secondary for
     * 30s and never connected to the primary. Alias secondary
     * CONNECTS to the primary listener (same class:
     * usap_pool_secondary -> usap_pool_primary). Bind is NOT
     * aliased: a real secondary zygote binding its own name
     * must not collide with / steal the primary listener. The
     * parent zygote accepts; fix68 SO_PEERCRED fake lets its
     * ZygoteConnection accept the peer. */
    const char *alias = NULL;
    if (!is_bind) {
        if (!strcmp(guest_abs, "/dev/socket/zygote_secondary"))
            alias = "/dev/socket/zygote";
        else if (!strcmp(guest_abs, "/dev/socket/usap_pool_secondary"))
            alias = "/dev/socket/usap_pool_primary";
    }
    const char *target_abs = alias ? alias : guest_abs;
    int sfd = pidfd_getfd_from(t->tgid, (int)req->data.args[0]);
    if (sfd < 0) {
        fprintf(stderr,
                "skernel: unix %s fix88 pid=%d %s pidfd_getfd "
                "failed: %s\n",
                is_bind ? "bind" : "connect", req->pid, guest_abs,
                strerror(-sfd));
        respond(nfd, req, 0, sfd, 0);
        return;
    }
    /* Abstract namespace (see guest_abstract_addr): filesystem
     * sockets in the rootfs got ENOENT on device. */
    struct sockaddr_un hun;
    socklen_t alen = guest_abstract_addr(&hun, target_abs);
    int r = is_bind ? bind(sfd, (struct sockaddr *)&hun, alen)
                    : connect(sfd, (struct sockaddr *)&hun, alen);
    int e = errno;
    close(sfd);
    fprintf(g_log, "  unix: %s(%s) -> abstract %s : %s\n",
            is_bind ? "bind" : "connect", guest_abs,
            hun.sun_path + 1, r == 0 ? "ok" : strerror(e));
    if (!strncmp(guest_abs, "/dev/socket/", 12) &&
        g_unix_log_count < 60) {
        g_unix_log_count++;
        fprintf(stderr,
                "skernel: unix %s fix88 pid=%d %s -> abstract %s : %s%s\n",
                is_bind ? "bind" : "connect", req->pid, guest_abs,
                hun.sun_path + 1, r == 0 ? "ok" : strerror(e),
                alias ? " (alias fix88)" : "");
    }
    if (r == 0) respond(nfd, req, 0, 0, 0);
    else respond(nfd, req, 0, -e, 0);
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
    /* repeated-syscall log suppression: a guest tight loop
     * (futex/getuid/writev in the P3 hang) must not explode the log;
     * binder: lines are separate and never suppressed */
    pid_t rep_pid = -1;
    int rep_nr = -1;
    uint64_t rep_args[3] = { 0, 0, 0 };
    long rep_count = 0;
    int initial_rc = -1;
    struct timespec initial_exit_at = { 0, 0 };
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        /* reap any descendant */
        for (;;) {
            int status;
            pid_t w = waitpid(-1, &status, WNOHANG);
            if (w <= 0) break;
            int rc = status_to_rc(status, w, w == initial);
            if (w == initial) {
                initial_rc = rc;
                clock_gettime(CLOCK_MONOTONIC, &initial_exit_at);
            }
            binder_proc_died(nfd, w);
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
        binder_check_deaths(nfd);
        logdw_sink_drain();
        prop_service_poll();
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
                /* P4a linger: a leftover daemon/orphan (binder_test
                 * server after SIGSYS death) kept the supervisor
                 * alive 10s past guest exit. After --linger
                 * seconds, kill remaining tracees and return. */
                if (g_linger_sec > 0 && initial_exit_at.tv_sec) {
                    struct timespec now;
                    clock_gettime(CLOCK_MONOTONIC, &now);
                    if (now.tv_sec - initial_exit_at.tv_sec >=
                        g_linger_sec) {
                        fprintf(stderr, "skernel: initial guest "
                                "exited %ds ago, killing leftover "
                                "tracees\n", g_linger_sec);
                        for (struct tracee *t = g_tracees; t;
                             t = t->next)
                            if (t->pid != initial)
                                kill(t->pid, SIGKILL);
                        int status;
                        while (waitpid(-1, &status, 0) > 0)
                            ;
                        fflush(g_log);
                        return initial_rc;
                    }
                }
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
        spin_note(req.pid, nr, (const uint64_t *)req.data.args);
        if (notifies % 10000 == 0)
            spin_report("window");
        struct tracee *t = get_tracee(req.pid);
        snprintf(last_syscall, sizeof(last_syscall), "%s (nr %d, pid %d)",
                 syscall_name(nr), nr, req.pid);
        if ((notifies <= 20 || notifies % 200 == 0) &&
            nr != __NR_sched_yield)
            fprintf(stderr, "skernel: notify #%ld: [%d] %s\n",
                    notifies, req.pid, syscall_name(nr));
        if ((pid_t)req.pid == rep_pid && nr == rep_nr &&
            req.data.args[0] == rep_args[0] &&
            req.data.args[1] == rep_args[1] &&
            req.data.args[2] == rep_args[2]) {
            rep_count++;
            if (rep_count == 4)
                fprintf(g_log, "[%d] %s ... (repeating, suppressed)\n",
                        req.pid, syscall_name(nr));
        } else {
            if (rep_count > 3)
                fprintf(g_log, "  ... %ld repeats suppressed\n",
                        rep_count - 3);
            rep_pid = req.pid;
            rep_nr = nr;
            rep_args[0] = req.data.args[0];
            rep_args[1] = req.data.args[1];
            rep_args[2] = req.data.args[2];
            rep_count = 1;
            fprintf(g_log,
                    "[%d] %s(%#llx, %#llx, %#llx, %#llx, %#llx, %#llx)\n",
                    req.pid, syscall_name(nr),
                    (unsigned long long)req.data.args[0],
                    (unsigned long long)req.data.args[1],
                    (unsigned long long)req.data.args[2],
                    (unsigned long long)req.data.args[3],
                    (unsigned long long)req.data.args[4],
                    (unsigned long long)req.data.args[5]);
        }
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
        else if (nr == __NR_ioctl) {
            int domain = 0;
            int kind = tracee_fd_kind(t, (int)req.data.args[0], &domain);
            if (kind == FDK_BINDER)
                handle_binder_ioctl(nfd, &req, t, domain);
            else
                respond_continue(nfd, &req);
        }
        else if (nr == __NR_close) {
            int domain = 0;
            int kind = tracee_fd_kind(t, (int)req.data.args[0], &domain);
            if (kind == FDK_BINDER) {
                int remaining = tracee_count_fds(t, FDK_BINDER, domain);
                fprintf(g_log, "  binder: close domain %d by %d "
                        "(%d fd records)\n", domain, t->tgid, remaining);
                tracee_forget_fd(t, (int)req.data.args[0]);
                /* Closing one dup must not kill the endpoint (or
                 * clear a context-manager claim) while another fd
                 * for the same domain is still open. */
                if (remaining <= 1)
                    binder_proc_died(nfd, t->tgid);
            } else {
                /* fix59: tombstone, not forget (see helper). */
                tracee_tombstone_fd(t, (int)req.data.args[0]);
            }
            respond_continue(nfd, &req);
        }
        else if (nr == 436 /* close_range */) {
            /* fix57: no handler before, records went stale.
             * CLOSE_RANGE_CLOEXEC(4) only sets cloexec, no close. */
            unsigned first = (unsigned)req.data.args[0];
            unsigned last = (unsigned)req.data.args[1];
            unsigned flags = (unsigned)req.data.args[2];
            if (!(flags & 4))
                tracee_tombstone_fd_range(t, first, last);
            respond_continue(nfd, &req);
        }
        else if (nr == __NR_dup || nr == __NR_dup3 ||
                 (nr == __NR_fcntl &&
                  (req.data.args[1] == 0 /*F_DUPFD*/ ||
                   req.data.args[1] == 1030 /*F_DUPFD_CLOEXEC*/))) {
            int domain = 0;
            int kind = tracee_fd_kind(t, (int)req.data.args[0], &domain);
            if (nr == __NR_fcntl) {
                /* F_DUPFD min-fd result unknown to us; close now
                 * clears records, so no stale target can linger. */
                respond_continue(nfd, &req);
            } else if (nr == __NR_dup3 &&
                       req.data.args[0] == req.data.args[1]) {
                respond(nfd, &req, (int)req.data.args[0], 0, 0);
            } else if (kind == FDK_NORMAL) {
                /* fix58: do NOT intercept NORMAL dup/dup3.
                 * fix57 ADDFD-installed every dup: dup3 SETFD onto
                 * an occupied target can fail, and pidfd_getfd+
                 * ADDFD per dup is slow. Kernel dup is correct;
                 * only drop the dup3 target's stale record (the
                 * new fd simply has no record, readlink falls
                 * back to the real target). */
                if (nr == __NR_dup3)
                    tracee_forget_fd(t, (int)req.data.args[1]);
                respond_continue(nfd, &req);
            } else {
                int sfd = pidfd_getfd_from(t->tgid, (int)req.data.args[0]);
                if (sfd < 0) {
                    respond_continue(nfd, &req);
                } else {
                    int newfd = nr == __NR_dup3 ? (int)req.data.args[1] : 0;
                    int cloexec = nr == __NR_dup3
                        ? !!(req.data.args[2] & O_CLOEXEC) : 0;
                    int gfd = install_fd_into(nfd, &req, sfd, newfd,
                                              cloexec);
                    close(sfd);
                    /* fix58: ADDFD SETFD onto occupied dup3 target
                     * may fail; fall back to kernel dup3 (record
                     * for new fd is then absent, not stale). */
                    if (gfd < 0) {
                        if (nr == __NR_dup3)
                            tracee_forget_fd(t, newfd);
                        respond_continue(nfd, &req);
                    }
                    else {
                        const char *fp = tracee_fd_path(
                            t, (int)req.data.args[0]);
                        if (fp && fp[0])
                            tracee_record_fd_kind(t, gfd, fp,
                                                  kind, domain);
                        else tracee_forget_fd(t, gfd);
                        respond(nfd, &req, gfd, 0, 0);
                    }
                }
            }
        }
        else if (nr == __NR_pread64) {
            /* fix88: AMS ctor died PowerProfile -> getXml(
             * 0x1170079) NotFoundException res/xml/
             * power_profile.xml, with ziparchive "failed to
             * read at offset 41045227" -- exactly that entry's
             * local-header offset in the guest framework-res.apk
             * (rootfs copy is byte-identical to super_dump and
             * contains the entry; no overlay/idmap in rootfs).
             * So the AssetManager zip fd read failed (dead fd
             * after forkSystemServer specialization is the
             * prime suspect; arsc is mmap'd so values resolve,
             * xml assets need pread). Emulate pread64 in the
             * supervisor and if the guest fd is dead serve from
             * the rootfs file named by the fd record (orig
             * survives tombstone). fix88: narrowed to
             * framework-res.apk only -- the only proven case --
             * so no other fd's pread is ever touched, and the
             * stderr log is capped (per-call logging stalls the
             * guest, fix58). Note fix87's regression was NOT
             * this handler (it never fired in the device log:
             * no "pread fix87" line); it was tombstone eviction
             * in the fd record table, see MAX_TRACEE_FDS. */
            const char *orig = tracee_fd_orig(t,
                                              (int)req.data.args[0]);
            size_t plen = orig ? strlen(orig) : 0;
            if (!orig || plen < 18 ||
                strcmp(orig + plen - 18, "/framework-res.apk")) {
                respond_continue(nfd, &req);
            } else {
                size_t count = (size_t)req.data.args[2];
                off_t off = (off_t)req.data.args[3];
                char *buf = count ? malloc(count) : NULL;
                ssize_t n = -1;
                int err = 0, resurrect = 0;
                int sfd = pidfd_getfd_from(t->tgid,
                                           (int)req.data.args[0]);
                if (sfd >= 0) {
                    n = pread(sfd, buf, count, off);
                    if (n < 0) err = errno;
                    close(sfd);
                } else {
                    err = errno;
                }
                if (n < 0) {
                    char host[PATH_MAX];
                    if (resolve_guest_buf(orig, 0, host,
                                          sizeof(host)) == 0) {
                        int hfd = open(host, O_RDONLY | O_CLOEXEC);
                        if (hfd >= 0) {
                            ssize_t m = pread(hfd, buf, count, off);
                            if (m >= 0) { n = m; resurrect = 1; }
                            else err = errno;
                            close(hfd);
                        }
                    }
                }
                static int pread_logs;
                if (pread_logs < 20 || n < 0 || resurrect) {
                    pread_logs++;
                    fprintf(stderr,
                            "skernel: pread fix88 pid=%d fd=%d %s "
                            "off=%lld count=%zu -> %zd errno=%d "
                            "resurrect=%d\n",
                            t->tgid, (int)req.data.args[0], orig,
                            (long long)off, count, n, err, resurrect);
                }
                if (n < 0)
                    respond(nfd, &req, 0, -err, 0);
                else if (n > 0 &&
                         child_write(req.pid, req.data.args[1],
                                     buf, n) < 0)
                    respond(nfd, &req, 0, -EFAULT, 0);
                else
                    respond(nfd, &req, n, 0, 0);
                free(buf);
            }
        }
        else if (nr == __NR_read || nr == __NR_write) {
            int domain = 0;
            int kind = tracee_fd_kind(t, (int)req.data.args[0], &domain);
            if (kind == FDK_BINDER) {
                respond(nfd, &req, 0, -EINVAL, 0);
            } else if (kind == FDK_SELINUX_ACCESS ||
                       kind == FDK_SELINUX_CONTEXT) {
                /* find fd record (siblings share fd table) */
                char *resp = NULL;
                for (struct tracee *s = g_tracees; s && !resp; s = s->next) {
                    if (s->tgid != t->tgid) continue;
                    for (int i = 0; i < s->nfds; i++)
                        if (s->fds[i].fd == (int)req.data.args[0])
                            resp = s->fds[i].selinux_resp;
                }
                if (!resp) {
                    respond_continue(nfd, &req);
                } else if (nr == __NR_write) {
                    char q[256] = "";
                    size_t qn = req.data.args[2] < sizeof(q) - 1
                                    ? req.data.args[2] : sizeof(q) - 1;
                    child_read(req.pid, req.data.args[1], q, qn);
                    if (kind == FDK_SELINUX_ACCESS)
                        snprintf(resp, 256,
                                 "ffffffff ffffffff 0 0 1 0\n");
                    else
                        snprintf(resp, 256, "%s", q);
                    fprintf(g_log, "  selinux %s write: %s -> %s",
                            kind == FDK_SELINUX_ACCESS ? "access"
                                                       : "context",
                            q, resp);
                    respond(nfd, &req, req.data.args[2], 0, 0);
                } else {
                    size_t n = strlen(resp);
                    if (n > req.data.args[2]) n = req.data.args[2];
                    if (n && child_write(req.pid, req.data.args[1], resp,
                                         n) < 0)
                        respond(nfd, &req, 0, -EFAULT, 0);
                    else {
                        resp[0] = 0; /* one-shot, then EOF */
                        fprintf(g_log, "  selinux %s read -> %zu bytes\n",
                                kind == FDK_SELINUX_ACCESS ? "access"
                                                           : "context",
                                n);
                        respond(nfd, &req, n, 0, 0);
                    }
                }
            } else {
                respond_continue(nfd, &req);
            }
        }
        else if (nr == __NR_fstat) {
            /* Bionic checks uid/gid/mode on the prop-area fd itself */
            const char *fp = tracee_fd_path(t, (int)req.data.args[0]);
            int domain = 0;
            int kind = tracee_fd_kind(t, (int)req.data.args[0], &domain);
            if (kind == FDK_BINDER) {
                struct stat st;
                stat("/dev/null", &st);
                st.st_mode = S_IFCHR | 0666;
                st.st_rdev = makedev(10, 235);
                st.st_uid = 0; st.st_gid = 0;
                st.st_size = 0;
                st.st_nlink = 1;
                if (child_write(req.pid, req.data.args[1], &st,
                                sizeof(st)) < 0)
                    respond(nfd, &req, 0, -EFAULT, 0);
                else
                    respond(nfd, &req, 0, 0, 0);
            } else if (fp && !strcmp(fp, "/dev/__properties__")) {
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
            } else if (fp && fp[0]) {
                /* fix56: nativeForkSystemServer died "Unable to
                 * stat 4": fstat on an fd in its fds_to_ignore
                 * vector (fdsan-tagged fds + control/eventfd/
                 * datagram globals) failed. If the real fd is
                 * gone (stale fdsan entry / raw close) but we
                 * have a guest-path record for it, answer a
                 * stat consistent with that guest path so
                 * FileDescriptorInfo can allowlist-check the
                 * readlink answer above; log it so the log
                 * names fd 4's identity. Real fd alive ->
                 * continue untouched. */
                int sfd = pidfd_getfd_from(t->tgid,
                                           (int)req.data.args[0]);
                struct stat st;
                int real_ok = sfd >= 0 && fstat(sfd, &st) == 0;
                if (sfd >= 0) close(sfd);
                if (real_ok && (int)req.data.args[0] > 2 &&
                    strstr(t->exe, "app_process") &&
                    (S_ISFIFO(st.st_mode) ||
                     (st.st_mode & S_IFMT) == 0)) {
                    /* fix63: pipe reused a tombstoned/recorded fd
                     * number; same FIFO scan death as below. */
                    fprintf(stderr, "skernel: fstat fix63 pid=%d "
                            "fd=%d record=%s mode=%o -> chr faked\n",
                            req.pid, (int)req.data.args[0], fp,
                            (unsigned)st.st_mode);
                    st.st_mode = S_IFCHR | 0600;
                    st.st_rdev = makedev(1, 3);
                    st.st_uid = 0; st.st_gid = 0;
                    st.st_size = 0; st.st_nlink = 1;
                    if (child_write(req.pid, req.data.args[1], &st,
                                    sizeof(st)) < 0)
                        respond(nfd, &req, 0, -EFAULT, 0);
                    else
                        respond(nfd, &req, 0, 0, 0);
                } else if (real_ok) {
                    respond_continue(nfd, &req);
                } else {
                    char host[PATH_MAX];
                    if (resolve_guest_buf(fp, 0, host, sizeof(host)) == 0 &&
                        stat(host, &st) == 0) {
                        st.st_uid = g_uid; st.st_gid = g_gid;
                    } else {
                        stat("/dev/null", &st);
                        st.st_mode = !strncmp(fp, "/dev/socket/", 12)
                            ? (S_IFSOCK | 0666)
                            : !strncmp(fp, "/dev/", 5)
                            ? (S_IFCHR | 0666) : (S_IFREG | 0644);
                        st.st_uid = 0; st.st_gid = 0;
                        st.st_size = 0; st.st_nlink = 1;
                    }
                    fprintf(stderr, "skernel: fstat fix60 pid=%d "
                            "fd=%d record=%s real=failed mode=%o "
                            "faked\n", req.pid,
                            (int)req.data.args[0], fp,
                            (unsigned)st.st_mode);
                    if (child_write(req.pid, req.data.args[1], &st,
                                    sizeof(st)) < 0)
                        respond(nfd, &req, 0, -EFAULT, 0);
                    else
                        respond(nfd, &req, 0, 0, 0);
                }
            } else if ((int)req.data.args[0] > 2 &&
                       strstr(t->exe, "app_process")) {
                /* fix63: forkSystemServer FileDescriptorInfo scan
                 * died "Unsupported st_mode for FD 49: FIFO": a
                 * live pipe with no fd record (pipe/pipe2 are not
                 * recorded; likely a Looper wake pipe). Tombstone
                 * fstat already answers S_IFCHR (mode 020666 in
                 * fix62 log, fd4 passed). For app_process only,
                 * answer FIFO and type-0 anon_inode fds
                 * (eventfd/epoll/timerfd stat as mode 0600 with
                 * no type bits) as char devices, matching the
                 * /dev/null readlink answer above, and log the
                 * fd identity. Other modes continue untouched;
                 * stdio pipes exempt (fd<=2, scan passed them). */
                int sfd = pidfd_getfd_from(t->tgid,
                                           (int)req.data.args[0]);
                struct stat st;
                int real_ok = sfd >= 0 && fstat(sfd, &st) == 0;
                if (sfd >= 0) close(sfd);
                if (real_ok && (S_ISFIFO(st.st_mode) ||
                                (st.st_mode & S_IFMT) == 0)) {
                    fprintf(stderr, "skernel: fstat fix63 pid=%d "
                            "fd=%d mode=%o -> chr faked\n", req.pid,
                            (int)req.data.args[0],
                            (unsigned)st.st_mode);
                    st.st_mode = S_IFCHR | 0600;
                    st.st_rdev = makedev(1, 3);
                    st.st_uid = 0; st.st_gid = 0;
                    st.st_size = 0; st.st_nlink = 1;
                    if (child_write(req.pid, req.data.args[1], &st,
                                    sizeof(st)) < 0)
                        respond(nfd, &req, 0, -EFAULT, 0);
                    else
                        respond(nfd, &req, 0, 0, 0);
                } else {
                    respond_continue(nfd, &req);
                }
            } else {
                respond_continue(nfd, &req);
            }
        }
        else if (nr == __NR_getsockname || nr == __NR_getpeername) {
            /* fix56: android_get_control_socket validates
             * getsockname sun_path == "/dev/socket/<name>";
             * our init sockets are abstract
             * skernel-<suppid>-/dev/socket/<name>, so fetch
             * failed ("Unable to fetch Zygote socket file
             * descriptor") and the globals stayed -1. Rewrite
             * abstract skernel-* names back to the guest
             * filesystem path. No rewrite needed -> continue. */
            int sfd = pidfd_getfd_from(t->tgid,
                                       (int)req.data.args[0]);
            struct sockaddr_un un;
            socklen_t ulen = sizeof(un);
            int done = 0;
            if (sfd >= 0 &&
                (nr == __NR_getsockname
                     ? getsockname(sfd, (struct sockaddr *)&un, &ulen)
                     : getpeername(sfd, (struct sockaddr *)&un, &ulen)) == 0 &&
                un.sun_family == AF_UNIX && un.sun_path[0] == 0) {
                /* fix57: abstract names are NOT NUL-terminated;
                 * bound by ulen or snprintf reads trailing
                 * garbage ("/dev/socket/zygote<junk>") and
                 * android_get_control_socket strcmp fails. */
                size_t nlen = ulen > offsetof(struct sockaddr_un,
                                              sun_path) + 1
                    ? ulen - offsetof(struct sockaddr_un, sun_path) - 1
                    : 0;
                char nm[sizeof(un.sun_path)];
                if (nlen >= sizeof(nm)) nlen = sizeof(nm) - 1;
                memcpy(nm, un.sun_path + 1, nlen);
                nm[nlen] = 0;
                const char *guest = NULL;
                if (!strncmp(nm, "skernel-", 8)) {
                    const char *slash = strchr(nm, '/');
                    if (slash) guest = slash;
                }
                if (guest) {
                    socklen_t cap = 0;
                    child_read(req.pid, req.data.args[2], &cap,
                               sizeof(cap));
                    struct sockaddr_un out;
                    memset(&out, 0, sizeof(out));
                    out.sun_family = AF_UNIX;
                    snprintf(out.sun_path, sizeof(out.sun_path),
                             "%s", guest);
                    socklen_t olen = (socklen_t)(
                        offsetof(struct sockaddr_un, sun_path) +
                        strlen(out.sun_path) + 1);
                    socklen_t wlen = olen < cap ? olen : cap;
                    /* fix58: log once per process is enough */
                    static int sockname_logged = 0;
                    if (!sockname_logged) {
                        sockname_logged = 1;
                        fprintf(stderr, "skernel: %s fix58 pid=%d "
                                "fd=%d -> %s\n", syscall_name(nr),
                                req.pid, (int)req.data.args[0],
                                out.sun_path);
                    }
                    if (child_write(req.pid, req.data.args[1], &out,
                                    wlen) < 0 ||
                        child_write(req.pid, req.data.args[2], &olen,
                                    sizeof(olen)) < 0)
                        respond(nfd, &req, 0, -EFAULT, 0);
                    else
                        respond(nfd, &req, 0, 0, 0);
                    done = 1;
                }
            }
            if (sfd >= 0) close(sfd);
            if (!done) respond_continue(nfd, &req);
        }
        else if (nr == __NR_mmap) {
            int domain = 0;
            int kind = tracee_fd_kind(t, (int)req.data.args[4], &domain);
            if (kind != FDK_BINDER) {
                respond_continue(nfd, &req);
            } else if (req.data.args[1] > BINDER_MMAP_SIZE) {
                fprintf(stderr, "skernel: binder mmap fix88 pid=%d "
                        "%llu bytes domain %d -> -EINVAL (over slot)\n",
                        req.pid,
                        (unsigned long long)req.data.args[1], domain);
                respond(nfd, &req, 0, -EINVAL, 0);
            } else {
                /* libbinder mmaps the driver fd (PROT_READ,
                 * MAP_PRIVATE|MAP_NORESERVE) and never dereferences
                 * it; parcels arrive as arena pointers. Answer with
                 * the per-domain slot beside the arena. The fd is
                 * an eventfd now, so a real mmap would fail. */
                uintptr_t slot = g_binder_arena + BINDER_ARENA_SIZE +
                                 (uintptr_t)domain * BINDER_MMAP_SIZE;
                fprintf(g_log, "  binder: mmap domain %d %llu bytes "
                        "-> slot %#lx\n", domain,
                        (unsigned long long)req.data.args[1],
                        (unsigned long)slot);
                /* fix79: visible proof the 2M system_server mmap
                 * now fits; cap so binder-heavy phases don't spam */
                static int binder_mmap_logged;
                if (binder_mmap_logged < 20) {
                    binder_mmap_logged++;
                    fprintf(stderr, "skernel: binder mmap fix88 "
                            "pid=%d domain %d %llu bytes -> slot "
                            "%#lx ok\n", req.pid, domain,
                            (unsigned long long)req.data.args[1],
                            (unsigned long)slot);
                }
                respond(nfd, &req, (int64_t)slot, 0, 0);
            }
        }
        else if (nr == __NR_munmap || nr == __NR_mprotect ||
                 nr == __NR_madvise) {
            uintptr_t addr = req.data.args[0];
            uintptr_t lo = g_binder_arena + BINDER_ARENA_SIZE;
            uintptr_t hi = lo + 3 * BINDER_MMAP_SIZE;
            if (g_binder_arena && addr >= lo && addr < hi) {
                /* fake binder mmap slot: never really unmap/protect
                 * the arena mapping */
                fprintf(g_log, "  binder: %s on mmap slot %#lx "
                        "-> faked ok\n", syscall_name(nr),
                        (unsigned long)addr);
                respond(nfd, &req, 0, 0, 0);
            } else {
                respond_continue(nfd, &req);
            }
        }
        else if (nr == __NR_fcntl &&
                 (req.data.args[1] == F_GETFL ||
                  req.data.args[1] == F_SETFL)) {
            int domain = 0;
            int kind = tracee_fd_kind(t, (int)req.data.args[0], &domain);
            if (kind != FDK_BINDER) {
                respond_continue(nfd, &req);
            } else {
                if (req.data.args[1] == F_GETFL) {
                    respond(nfd, &req,
                            O_RDWR | (tracee_fd_nonblock(
                                          t, (int)req.data.args[0])
                                          ? O_NONBLOCK : 0),
                            0, 0);
                } else {
                    int nb = !!(req.data.args[2] & O_NONBLOCK);
                    tracee_set_fd_nonblock(t, (int)req.data.args[0],
                                           nb);
                    fprintf(g_log, "  binder: fcntl F_SETFL domain %d "
                            "nonblock=%d by %d\n", domain, nb,
                            t->tgid);
                    respond(nfd, &req, 0, 0, 0);
                }
            }
        }
        else if (nr == __NR_getsockopt &&
                 req.data.args[1] == 1 /* SOL_SOCKET */ &&
                 req.data.args[2] == 17 /* SO_PEERCRED */) {
            /* fix68/71: peer identity lie. Real peercred is the
             * host app uid. fix70 log PROVED the criterion:
             * fake uid=0 was read (this log line fired) and
             * ZygoteConnection.<init>:97 still threw
             * ZygoteSecurityException "Only system UID is allowed"
             * -- it accepts uid==1000 (SYSTEM_UID) only, root is
             * rejected. Answer ucred {pid=1, uid=1000, gid=1000}. */
            struct { int pid; unsigned uid, gid; } cred =
                { 1, 1000, 1000 };
            static int peercred_logged;
            if (!peercred_logged) {
                peercred_logged = 1;
                fprintf(stderr,
                        "skernel: getsockopt SO_PEERCRED faked "
                        "fix88 pid=%d -> uid=1000\n", req.pid);
            }
            child_write(req.pid, req.data.args[3], &cred,
                        sizeof(cred));
            socklen_t clen = sizeof(cred);
            child_write(req.pid, req.data.args[4], &clen,
                        sizeof(clen));
            respond(nfd, &req, 0, 0, 0);
        }
        else if (nr == __NR_accept4 || nr == __NR_accept) {
            if ((int)req.data.args[0] == g_zygote_sock_fd ||
                (int)req.data.args[0] == g_usap_sock_fd)
                fprintf(stderr,
                        "skernel: accept fix88 pid=%d on init "
                        "socket fd=%d\n",
                        req.pid, (int)req.data.args[0]);
            respond_continue(nfd, &req);
        }
        else if (nr == __NR_connect)
            handle_unix_socket_op(nfd, &req, t, 0);
        else if (nr == __NR_bind)
            handle_unix_socket_op(nfd, &req, t, 1);
        else if (nr == __NR_chdir || nr == __NR_fchdir)
            handle_chdir(nfd, &req, t);
        else if (nr == __NR_getcwd)
            handle_getcwd(nfd, &req, t);
        else if (nr == __NR_rt_sigaction &&
                 ((int)req.data.args[0] == SIGSYS ||
                  (int)req.data.args[0] == 34)) {
            /* Guest must not replace our exec handler. Signal 34
             * is libandroidio AsynchronousCloseMonitor's blocked-
             * thread signal; on device its sigaction failed with
             * ENOENT, leaving a pending IOException that aborted
             * app_process in RuntimeInit. Pretend both installs
             * worked; report old handler as SIG_DFL. */
            fprintf(g_log, "  rt_sigaction(%d) -> faked success\n",
                    (int)req.data.args[0]);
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
             * wait/kill semantics need them), futex, sockets,
             * poll/epoll (binder fd is a supervisor-signaled
             * eventfd, so readiness is real). */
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

/* fix55: guest must not inherit supervisor fds. Fix54 log:
 * forkSystemServer died JNI FatalError "(system_server) Not
 * allowlisted (3): /data/data/dev.skernel.p4a/files/p7.log" --
 * the supervisor --log FILE (fopen, no CLOEXEC) was fd 3 in
 * every guest descendant, and nativeForkSystemServer rejects
 * open fds outside its allowlist (stdio + ANDROID_SOCKET_*).
 * Close everything in the guest child except stdio, the
 * seccomp control socket (closed after go) and the init
 * sockets 190/191. Supervisor keeps its own copies. Guest
 * descendants then only ever hold fds they opened themselves
 * (binder eventfd, props memfd -- allowlisted/closed by
 * zygote before the check, as fix54 got past them to fd 3).
 * Audit line names every fd seen so one log settles it. */
static void guest_close_extra_fds(int ctrl_sock) {
    DIR *d = opendir("/proc/self/fd");
    if (!d) return;
    int dfd = dirfd(d);
    int fds[256], n = 0;
    struct dirent *de;
    while ((de = readdir(d)) && n < 256) {
        if (de->d_name[0] == '.') continue;
        fds[n++] = atoi(de->d_name);
    }
    /* audit before closing (readlink targets) */
    for (int i = 0; i < n; i++) {
        int fd = fds[i];
        if (fd == dfd) continue;
        char linkpath[64], target[PATH_MAX];
        snprintf(linkpath, sizeof(linkpath), "/proc/self/fd/%d", fd);
        ssize_t m = readlink(linkpath, target, sizeof(target) - 1);
        if (m < 0) snprintf(target, sizeof(target), "?");
        else target[m] = 0;
        int keep = fd <= 2 || fd == ctrl_sock ||
                   fd == g_zygote_sock_fd || fd == g_usap_sock_fd;
        fprintf(stderr, "skernel: guest fd audit fix55 fd=%d %s %s\n",
                fd, keep ? "keep" : "close", target);
    }
    closedir(d);
    for (int i = 0; i < n; i++) {
        int fd = fds[i];
        if (fd <= 2 || fd == ctrl_sock || fd == dfd ||
            fd == g_zygote_sock_fd || fd == g_usap_sock_fd)
            continue;
        close(fd);
    }
}

static void child_run(int sock, const char *guest_prog, char **guest_argv,
                      int guest_argc) {
    guest_close_extra_fds(sock);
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
        r = load_interp(prog.interp, &interp);
        if (r < 0) { errno = -r; die("load interp"); }
    }
    /* environment: inherit host, add guest basics */
    int envc = 0;
    while (environ[envc]) envc++;
    char **envp = malloc(sizeof(char *) * (envc + 10));
    int n = 0;
    for (int i = 0; i < envc; i++) {
        /* drop host Android vars that would confuse guest;
         * ANDROID_SOCKET_* is the host zygote's init-socket fds
         * (fix52: guest listen ENOTSOCK on leaked fd 29) --
         * replaced below with our own guest sockets */
        if (!strncmp(environ[i], "ANDROID_ROOT=", 13) ||
            !strncmp(environ[i], "ANDROID_DATA=", 13) ||
            !strncmp(environ[i], "ANDROID_SOCKET_", 15) ||
            !strncmp(environ[i], "BOOTCLASSPATH=", 14) ||
            !strncmp(environ[i], "PATH=", 5))
            continue;
        envp[n++] = environ[i];
    }
    if (g_zygote_sock_fd >= 0) {
        char *e = malloc(64);
        snprintf(e, 64, "ANDROID_SOCKET_zygote=%d",
                 g_zygote_sock_fd);
        envp[n++] = e;
    }
    if (g_usap_sock_fd >= 0) {
        char *e = malloc(64);
        snprintf(e, 64, "ANDROID_SOCKET_usap_pool_primary=%d",
                 g_usap_sock_fd);
        envp[n++] = e;
    }
    envp[n++] = "ANDROID_ROOT=/system";
    envp[n++] = "ANDROID_DATA=/data";
    envp[n++] = "PATH=/system/bin:/system/xbin";
    envp[n++] = "HOME=/data/local/tmp";
    envp[n++] = "TMPDIR=/data/local/tmp";
    envp[n++] = "SHELL=/system/bin/sh";
    envp[n] = NULL;
    record_prev_images(&prog, prog.interp[0] ? &interp : &prog);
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
struct prop_entry { char *name; char *value; uint32_t area_off; };
static unsigned char *g_props_area_map; /* MAP_SHARED of memfd */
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
        p->area_off = 128 + poff; /* prop_info offset in area */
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
    /* P7: app_process64 property_get("ro.product.cpu.abilist64")
     * and returns 0 silently (log only) when empty -- on device
     * P7 app_process exit=0 with no hello and no jars opened.
     * build.prop only carries ro.<partition>.product.cpu.abilist*
     * (ro.system./ro.vendor./ro.odm.); real init synthesizes the
     * canonical ro.product.cpu.abilist* from those. Do the same. */
    {
        const char *abi_fields[] = { "abilist", "abilist32",
                                     "abilist64" };
        for (size_t fi = 0; fi < 3; fi++) {
            char canon[128];
            snprintf(canon, sizeof(canon), "ro.product.cpu.%s",
                     abi_fields[fi]);
            if (prop_get(canon)) continue;
            for (size_t si = 0; si < sizeof(srcs)/sizeof(srcs[0]); si++) {
                char key[128];
                snprintf(key, sizeof(key), "ro.%s.product.cpu.%s",
                         srcs[si], abi_fields[fi]);
                const char *v = prop_get(key);
                if (v && *v) { prop_set(canon, v, 1); break; }
            }
        }
        fprintf(stderr, "skernel: abilist64=%s\n",
                prop_get("ro.product.cpu.abilist64") ?: "(null)");
    }
    /* fix79: host Edge 70 is 64-bit only (Mason's reminder) --
     * guest must see a 64-only device. Guest build.prop says
     * ro.zygote=zygote64_32 + abilist32=armeabi-v7a,armeabi,
     * which made system_server waitForSecondaryZygote (fix70
     * alias kept as defense). Force 64-only props, canonical
     * and per-partition, so hasSecondZygote=false. */
    {
        const char *parts[] = { "", "system.", "vendor.", "odm.",
                                "product.", "system_ext." };
        for (size_t pi = 0; pi < sizeof(parts)/sizeof(parts[0]);
             pi++) {
            char key[128];
            snprintf(key, sizeof(key), "ro.%sproduct.cpu.abilist",
                     parts[pi]);
            prop_set(key, "arm64-v8a", 1);
            snprintf(key, sizeof(key),
                     "ro.%sproduct.cpu.abilist32", parts[pi]);
            prop_set(key, "", 1);
            snprintf(key, sizeof(key),
                     "ro.%sproduct.cpu.abilist64", parts[pi]);
            prop_set(key, "arm64-v8a", 1);
        }
        prop_set("ro.zygote", "zygote64", 1);
        fprintf(stderr,
                "skernel: 64-only props fix88 ro.zygote=%s "
                "abilist=%s abilist32='%s'\n",
                prop_get("ro.zygote"),
                prop_get("ro.product.cpu.abilist"),
                prop_get("ro.product.cpu.abilist32"));
    }
    if (!prop_get("ro.build.fingerprint")) {
        const char *v = prop_get("ro.system.build.fingerprint");
        if (!v) v = prop_get("ro.vendor.build.fingerprint");
        if (v) prop_set("ro.build.fingerprint", v, 1);
    }
    if (!prop_get("ro.property_service.version"))
        prop_set("ro.property_service.version", "2", 1);
    /* Bootloader SKU props: libvintf selects the device manifest as
     * /vendor/etc/vintf/manifest_<sku>.xml (sku from
     * ro.boot.product.vendor.sku / ro.boot.product.hardware.sku)
     * and only then merges manifest/ fragments. The rootfs ships
     * manifest_kalama.xml + fragments (mapper passthrough declared
     * in a fragment) but no manifest.xml, and build.prop carries
     * no ro.boot.* sku, so without this the device manifest is
     * empty: HIDL getService sees transport EMPTY and returns
     * null before any dlopen ("gralloc-mapper is missing", P5a
     * fix3 on device). On real dm1q the bootloader sets the sku
     * to the platform codename; synthesize it from
     * ro.board.platform like init would expose it. */
    {
        const char *plat = prop_get("ro.board.platform");
        if (plat && *plat) {
            if (!prop_get("ro.boot.product.vendor.sku"))
                prop_set("ro.boot.product.vendor.sku", plat, 1);
            if (!prop_get("ro.boot.product.hardware.sku"))
                prop_set("ro.boot.product.hardware.sku", plat, 1);
        }
        /* Decisive on stderr (captured into P5A-DIAG): fix4 still
         * aborted after requestBuffer with no passthrough lines,
         * so show whether sku synthesis actually happened. */
        fprintf(stderr, "skernel: sku vendor=%s hardware=%s\n",
                prop_get("ro.boot.product.vendor.sku") ?: "(null)",
                prop_get("ro.boot.product.hardware.sku") ?: "(null)");
    }
    /* libbinder's defaultServiceManager() blocks in
     * WaitForProperty("servicemanager.ready","true") logging
     * "Waited for servicemanager.ready..." until init/servicemanager
     * sets it -- on device this hung `service list` forever (tight
     * futex/getuid/writev loop in p3.log) because nothing ever set
     * it. The supervisor registry answers from the start, so ready
     * is honest. hwservicemanager.ready likewise for HIDL clients. */
    prop_set("servicemanager.ready", "true", 1);
    prop_set("hwservicemanager.ready", "true", 1);
    /* Placeholders for props daemons set at runtime via
     * property_service: the area trie is fixed at startup, so a
     * setprop for a name not present here can only be acked, not
     * stored. Pre-seed the common ones (empty = unset-ish). */
    const char *runtime_props[] = {
        "sys.boot_completed", "dev.bootcomplete",
        "init.svc.servicemanager", "init.svc.hwservicemanager",
        "init.svc.surfaceflinger", "init.svc.zygote",
        "init.svc.logd", "init.svc.installd", "init.svc.vold",
        "init.svc.netd", "init.svc.audioserver",
        "init.svc.cameraserver", "init.svc.media",
        "init.svc.keystore2", "init.svc.gatekeeperd",
        "sys.init.perf_lsm_hooks", "skernel.test",
        /* P6 bootanimation: dynamic props it polls/sets. Without
         * pre-seeding, property_service could only ack setprop
         * (trie fixed at startup) and getprop stayed empty, so
         * service.bootanim.exit=1 was never observed on device. */
        "service.bootanim.exit", "debug.sf.nobootanimation",
        "boot.fps", "boot.sfbootcomplete", "media.audio_policy",
        "persist.sys.sf.hs_mode", "security.ode.cryptkeeper.status",
        "vold.crypt.type", "ro.boot.quiescent", "ro.crypto.state",
        NULL
    };
    for (int i = 0; runtime_props[i]; i++)
        if (!prop_get(runtime_props[i]))
            prop_set(runtime_props[i], "", 1);
    /* Initial values bootanimation expects at start (init would
     * have set these; p6-test setprops them too, now stored). */
    if (!prop_get("service.bootanim.exit")[0])
        prop_set("service.bootanim.exit", "0", 1);
    if (!prop_get("debug.sf.nobootanimation")[0])
        prop_set("debug.sf.nobootanimation", "0", 1);
    if (!prop_get("boot.fps")[0])
        prop_set("boot.fps", "30", 1);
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
    g_props_area_map = mmap(NULL, total, PROT_READ | PROT_WRITE,
                            MAP_SHARED, g_props_memfd, 0);
    if (g_props_area_map == MAP_FAILED) g_props_area_map = NULL;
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

/* Update a prop in the shared area in place (property_service).
 * Short values only; long-value props keep their long form.
 * Serial protocol: dirty bit set while writing, then
 * serial = len<<24 | counter; futex-wake waiters on the prop_info
 * serial word and the area serial (shared page, so waking via our
 * mapping wakes guest waiters on theirs). */
static int prop_update_runtime(const char *name, const char *value) {
    if (!g_props_area_map) return 0;
    for (int i = 0; i < g_nprops; i++) {
        if (strcmp(g_props[i].name, name)) continue;
        if (!strncmp(name, "ro.", 3) && g_props[i].value[0])
            return 0; /* ro.* set once */
        size_t vlen = strlen(value);
        if (vlen >= 92) return 0;
        unsigned char *pi = g_props_area_map + g_props[i].area_off;
        uint32_t serial;
        memcpy(&serial, pi, 4);
        if (serial & (1U << 16)) return 0; /* long value form */
        uint32_t dirty = serial | 1U;
        memcpy(pi, &dirty, 4);
        __sync_synchronize();
        memset(pi + 4, 0, 92);
        memcpy(pi + 4, value, vlen + 1);
        __sync_synchronize();
        uint32_t counter = (serial & 0xffffffU) + 2;
        uint32_t nserial = ((uint32_t)vlen << 24) | (counter & 0xffffffU);
        memcpy(pi, &nserial, 4);
        /* area serial bump + wakes */
        uint32_t *area_serial = (uint32_t *)(g_props_area_map + 4);
        __sync_fetch_and_add(area_serial, 1);
        syscall(SYS_futex, pi, 1 /*FUTEX_WAKE*/, 0x7fffffff,
                NULL, NULL, 0);
        syscall(SYS_futex, area_serial, 1, 0x7fffffff,
                NULL, NULL, 0);
        free(g_props[i].value);
        g_props[i].value = strdup(value);
        return 1;
    }
    return 0;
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
            g_log = fopen(argv[i + 1], "we"); /* CLOEXEC: fix55 */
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
        } else if (i + 1 < argc && !strcmp(argv[i], "--frame-file")) {
            g_frame_file = argv[i + 1];
            i += 2;
        } else if (i + 1 < argc && !strcmp(argv[i], "--linger")) {
            g_linger_sec = atoi(argv[i + 1]);
            i += 2;
        } else if (!strcmp(argv[i], "--no-seccomp")) {
            g_no_seccomp = 1;
            i += 1;
        } else break;
    }
    if (argc - i < 2) {
        fprintf(stderr,
                "usage: skernel [--log FILE] [--timeout SEC] [--uid N] "
                "[--frame-file FILE] [--linger SEC] "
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

    virt_sf_init();
    /* binder arena: pre-mapped at a fixed VA before fork so every
     * guest process has it at the same address (COW); supervisor
     * writes delivered parcels there via process_vm_writev. */
    {
        static const uintptr_t bases[] = {
            BINDER_ARENA_BASE, 0x5000000000ULL, 0x4000000000ULL,
            0x3000000000ULL,
        };
        for (size_t i = 0; i < sizeof(bases) / sizeof(bases[0]); i++) {
            void *m = mmap((void *)bases[i], BINDER_MAP_TOTAL,
                           PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS |
                               MAP_FIXED_NOREPLACE,
                           -1, 0);
            if (m != MAP_FAILED) {
                g_binder_arena = (uintptr_t)m;
                break;
            }
        }
        if (!g_binder_arena) die("mmap binder arena");
    }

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
    logdw_sink_setup();
    prop_service_setup();
    zygote_sockets_setup();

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
