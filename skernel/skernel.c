/* skernel P1 prototype: custom ELF loader + seccomp-notify supervisor.
 *
 * Original code written for the skernel exploration (MIT tree). It runs one
 * guest program (e.g. Samsung stock /system/bin/sh) from an extracted rootfs
 * without execve()ing it: the child maps the guest ELF and its PT_INTERP
 * interpreter into anonymous memory itself (bypassing Android W^X exec
 * restrictions on app-writable storage), installs a seccomp filter that
 * reports every syscall to the supervisor via SECCOMP_RET_USER_NOTIF, and
 * jumps to the interpreter entry point. The supervisor logs every syscall,
 * rewrites absolute guest paths into the rootfs for openat/access/stat/
 * readlink (resolving guest symlinks itself, since their targets are
 * absolute guest paths), and lets everything else continue in the kernel.
 *
 * Usage: skernel [--log FILE] ROOTFS GUEST_PROG [ARGS...]
 *   e.g. skernel ./rootfs-min /system/bin/sh -c 'echo hi'
 *
 * P1 limitations (see docs/P1_DESIGN.md): execve/execveat return -ENOSYS
 * (guest cannot spawn helpers yet), relative paths and /proc,/sys,/dev pass
 * through to the host, identity syscalls are not faked yet.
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
#include <sys/wait.h>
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

static const char *g_rootfs;
static FILE *g_log;
static int g_timeout_sec = 10; /* watchdog; 0 disables */
static int g_no_seccomp = 0;   /* diagnostic: loader only (qemu test) */
static volatile sig_atomic_t g_sigchld = 0;
static void on_sigchld(int sig) { (void)sig; g_sigchld = 1; }

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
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
/* ELF loader (child side)                                             */
/* ------------------------------------------------------------------ */
struct loaded {
    uintptr_t base;      /* load bias */
    uintptr_t entry;
    uintptr_t phdr;      /* address of program headers in memory */
    int phnum;
    char interp[PATH_MAX];
};

static void *read_file(const char *path, size_t *len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) die(path);
    struct stat st;
    if (fstat(fd, &st) < 0) die("fstat");
    void *buf = malloc(st.st_size);
    if (!buf) die("malloc");
    size_t off = 0;
    while (off < (size_t)st.st_size) {
        ssize_t n = read(fd, (char *)buf + off, st.st_size - off);
        if (n <= 0) die("read");
        off += n;
    }
    close(fd);
    *len = st.st_size;
    return buf;
}

/* Map an ELF64 ET_DYN/ET_EXEC image into anonymous memory. Segments are
 * copied, then mprotected to their final permissions, so no file-backed
 * PROT_EXEC mapping of app-writable storage is ever created. */
static struct loaded load_elf(const char *host_path) {
    size_t len;
    unsigned char *img = read_file(host_path, &len);
    if (len < sizeof(Elf64_Ehdr) || memcmp(img, ELFMAG, SELFMAG) != 0 ||
        img[EI_CLASS] != ELFCLASS64)
        die("not an ELF64 file");
    Elf64_Ehdr *eh = (Elf64_Ehdr *)img;
    Elf64_Phdr *ph = (Elf64_Phdr *)(img + eh->e_phoff);

    uintptr_t lo = UINTPTR_MAX, hi = 0;
    struct loaded out;
    memset(&out, 0, sizeof(out));
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD) {
            uintptr_t a = ph[i].p_vaddr & ~0xfffUL;
            uintptr_t b = ph[i].p_vaddr + ph[i].p_memsz;
            if (a < lo) lo = a;
            if (b > hi) hi = b;
        } else if (ph[i].p_type == PT_INTERP) {
            size_t n = ph[i].p_filesz < sizeof(out.interp) - 1
                           ? ph[i].p_filesz : sizeof(out.interp) - 1;
            memcpy(out.interp, img + ph[i].p_offset, n);
            out.interp[n] = 0;
        }
    }
    if (lo == UINTPTR_MAX) die("no PT_LOAD");
    size_t span = hi - lo;
    int fixed = (eh->e_type == ET_EXEC);
    void *mem = mmap(fixed ? (void *)lo : NULL, span, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | (fixed ? MAP_FIXED_NOREPLACE : 0),
                     -1, 0);
    if (mem == MAP_FAILED) die("mmap image");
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
        if (mprotect((void *)a, b - a, prot) < 0) die("mprotect segment");
    }
    out.base = bias;
    out.entry = bias + eh->e_entry;
    out.phdr = bias + eh->e_phoff;
    out.phnum = eh->e_phnum;
    free(img);
    return out;
}

/* Resolve a guest absolute path to a host path inside the rootfs,
 * following guest symlinks component-wise (their targets are absolute
 * guest paths and must not escape to the host). Returns malloc'd host
 * path, or NULL if the path should pass through to the host (/proc,
 * /sys, /dev in P1). If final_nofollow is set, the last component is
 * not followed (for readlink/lstat semantics). */
static char *resolve_guest(const char *guest, int final_nofollow) {
    if (guest[0] != '/') return NULL;
    if (!strncmp(guest, "/proc/", 6) || !strcmp(guest, "/proc") ||
        !strncmp(guest, "/sys/", 5) || !strcmp(guest, "/sys") ||
        !strncmp(guest, "/dev/", 5) || !strcmp(guest, "/dev"))
        return NULL;
    char cur[PATH_MAX];
    snprintf(cur, sizeof(cur), "%s", guest);
    for (int hops = 0; hops < 40; hops++) {
        /* walk components, find first symlink */
        char host[PATH_MAX];
        snprintf(host, sizeof(host), "%s%s", g_rootfs, cur);
        char *save = NULL;
        char work[PATH_MAX];
        snprintf(work, sizeof(work), "%s", cur);
        char prefix[PATH_MAX] = "";
        char *comp = strtok_r(work, "/", &save);
        int restarted = 0;
        while (comp) {
            char next_prefix[PATH_MAX];
            snprintf(next_prefix, sizeof(next_prefix), "%s/%s", prefix, comp);
            char *rest = save; /* remaining components, may be "" */
            int is_final = (!rest || !*rest);
            char hpath[PATH_MAX];
            snprintf(hpath, sizeof(hpath), "%s%s", g_rootfs, next_prefix);
            struct stat st;
            if (lstat(hpath, &st) == 0 && S_ISLNK(st.st_mode) &&
                !(is_final && final_nofollow)) {
                char target[PATH_MAX];
                ssize_t n = readlink(hpath, target, sizeof(target) - 1);
                if (n < 0) break;
                target[n] = 0;
                char rebuilt[PATH_MAX];
                if (target[0] == '/')
                    snprintf(rebuilt, sizeof(rebuilt), "%s%s%s", target,
                             is_final ? "" : "/", is_final ? "" : rest);
                else
                    snprintf(rebuilt, sizeof(rebuilt), "%s/%s%s%s", prefix,
                             target, is_final ? "" : "/",
                             is_final ? "" : rest);
                snprintf(cur, sizeof(cur), "%s", rebuilt);
                restarted = 1;
                break;
            }
            snprintf(prefix, sizeof(prefix), "%s", next_prefix);
            comp = strtok_r(NULL, "/", &save);
        }
        if (!restarted) {
            char *out = malloc(PATH_MAX);
            snprintf(out, PATH_MAX, "%s%s", g_rootfs, cur);
            (void)host;
            return out;
        }
    }
    errno = ELOOP;
    return NULL;
}

/* ------------------------------------------------------------------ */
/* supervisor side                                                     */
/* ------------------------------------------------------------------ */
static const char *syscall_name(int nr) {
    switch (nr) {
#define N(x) case __NR_##x: return #x
    N(read); N(write); N(openat); N(close); N(newfstatat); N(fstat);
    N(lseek); N(mmap); N(mprotect); N(munmap); N(brk); N(rt_sigaction);
    N(rt_sigprocmask); N(rt_sigreturn); N(ioctl); N(pread64); N(pwrite64);
    N(readv); N(writev); N(pipe2); N(mremap);
    N(msync); N(mincore); N(madvise); N(dup); N(dup3); N(nanosleep);
    N(getpid); N(socket); N(connect); N(accept4); N(sendto); N(recvfrom);
    N(sendmsg); N(recvmsg); N(setsockopt); N(getsockopt); N(clone);
    N(clone3); N(execve); N(execveat); N(exit); N(exit_group);
    N(wait4); N(kill); N(uname); N(fcntl); N(flock); N(fsync);
    N(fdatasync); N(truncate); N(ftruncate); N(getdents64); N(getcwd);
    N(chdir); N(renameat); N(mkdirat); N(unlinkat); N(symlinkat);
    N(readlinkat); N(fchmodat); N(fchownat); N(umask); N(gettimeofday);
    N(getuid); N(getgid); N(geteuid); N(getegid); N(setuid); N(setgid);
    N(getgroups); N(capget); N(capset); N(prctl);
    N(set_tid_address); N(set_robust_list); N(futex); N(sched_yield);
    N(getcpu); N(epoll_create1); N(epoll_ctl); N(epoll_pwait);
    N(clock_gettime); N(clock_nanosleep); N(openat2); N(statx);
    N(faccessat); N(faccessat2); N(rseq); N(memfd_create);
    N(copy_file_range); N(getrandom); N(sysinfo); N(times);
    N(sched_getaffinity); N(sched_setaffinity); N(sigaltstack);
    N(tgkill); N(tkill); N(membarrier); N(userfaultfd);
#undef N
    default: return "?";
    }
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

/* For .so/linker files, hand the guest a memfd copy instead of a real
 * file fd: the guest linker mmaps segments PROT_EXEC, and a memfd
 * (anonymous inode, like JIT memory) is far more likely to pass Android
 * W^X/SELinux than a file in app-writable storage. */
static int maybe_memfd(int fd, const char *host_path, int flags) {
    size_t l = strlen(host_path);
    int is_lib = strstr(host_path, ".so") ||
                 strstr(host_path, "/linker64") || strstr(host_path, "/linker");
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

static void handle_openat(int nfd, struct seccomp_notif *req, pid_t pid,
                          int is_openat2) {
    int dirfd = (int)req->data.args[0];
    char path[PATH_MAX];
    if (child_read_str(pid, req->data.args[1], path, sizeof(path)) < 0) {
        respond(nfd, req, 0, -EFAULT, 0);
        return;
    }
    int flags;
    if (is_openat2) {
        struct { uint64_t flags, mode, resolve; } how;
        if (child_read(pid, req->data.args[2], &how, sizeof(how)) < 0) {
            respond(nfd, req, 0, -EFAULT, 0);
            return;
        }
        flags = (int)how.flags;
    } else {
        flags = (int)req->data.args[2];
    }
    mode_t mode = is_openat2 ? 0 : (mode_t)req->data.args[3];
    char *host = (dirfd == AT_FDCWD) ? resolve_guest(path, flags & O_NOFOLLOW)
                                     : NULL;
    if (!host) { /* relative or passthrough: kernel does it */
        fprintf(g_log, "  openat(%s) -> continue\n", path);
        respond(nfd, req, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
        return;
    }
    int fd = open(host, flags | O_CLOEXEC, mode);
    int saved = errno;
    fprintf(g_log, "  openat(%s) -> %s : %s\n", path, host,
            fd < 0 ? strerror(saved) : "ok");
    free(host);
    if (fd < 0) {
        respond(nfd, req, 0, -saved, 0);
        return;
    }
    fd = maybe_memfd(fd, path, flags);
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
    }
    close(fd);
}

static void handle_path_op(int nfd, struct seccomp_notif *req, pid_t pid) {
    int nr = req->data.nr;
    int dirfd = (int)req->data.args[0];
    char path[PATH_MAX];
    if (child_read_str(pid, req->data.args[1], path, sizeof(path)) < 0) {
        respond(nfd, req, 0, -EFAULT, 0);
        return;
    }
    int nofollow = 0;
    if (nr == __NR_newfstatat) nofollow = req->data.args[3] & AT_SYMLINK_NOFOLLOW;
    if (nr == __NR_statx) nofollow = !(req->data.args[2] & AT_SYMLINK_FOLLOW);
    if (nr == __NR_readlinkat) nofollow = 1;
    char *host = (dirfd == AT_FDCWD) ? resolve_guest(path, nofollow) : NULL;
    if (!host) {
        respond(nfd, req, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
        return;
    }
    fprintf(g_log, "  %s(%s) -> %s\n", syscall_name(nr), path, host);
    int64_t val = 0;
    int32_t err = 0;
    if (nr == __NR_faccessat || nr == __NR_faccessat2) {
        int mode = (int)req->data.args[2];
        if (access(host, mode) < 0) err = -errno;
    } else if (nr == __NR_newfstatat) {
        struct stat st;
        int r = nofollow ? lstat(host, &st) : stat(host, &st);
        if (r < 0) err = -errno;
        else if (child_write(pid, req->data.args[2], &st, sizeof(st)) < 0)
            err = -EFAULT;
    } else if (nr == __NR_statx) {
        struct statx stx;
        unsigned mask = (unsigned)req->data.args[3];
        int r = statx(AT_FDCWD, host, nofollow ? AT_SYMLINK_NOFOLLOW : 0,
                      mask, &stx);
        if (r < 0) err = -errno;
        else if (child_write(pid, req->data.args[4], &stx, sizeof(stx)) < 0)
            err = -EFAULT;
    } else if (nr == __NR_readlinkat) {
        char target[PATH_MAX];
        ssize_t n = readlink(host, target, sizeof(target));
        if (n < 0) err = -errno;
        else {
            size_t cap = req->data.args[3];
            if ((size_t)n > cap) n = cap;
            if (child_write(pid, req->data.args[2], target, n) < 0)
                err = -EFAULT;
            else val = n;
        }
    }
    free(host);
    respond(nfd, req, val, err, 0);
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

/* Reap child if it exited; returns exit code or -1 if still running. */
static int reap(pid_t child, int block) {
    int status;
    pid_t w = waitpid(child, &status, block ? 0 : WNOHANG);
    if (w != child) return -1;
    if (WIFEXITED(status)) {
        fprintf(stderr, "skernel: guest exited normally, code %d\n",
                WEXITSTATUS(status));
        fprintf(g_log, "skernel: guest exited normally, code %d\n",
                WEXITSTATUS(status));
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        fprintf(stderr, "skernel: guest killed by signal %d (%s)%s\n",
                WTERMSIG(status), strsignal(WTERMSIG(status)),
                WCOREDUMP(status) ? " (core dumped)" : "");
        fprintf(g_log, "skernel: guest killed by signal %d (%s)%s\n",
                WTERMSIG(status), strsignal(WTERMSIG(status)),
                WCOREDUMP(status) ? " (core dumped)" : "");
        return 128 + WTERMSIG(status);
    }
    return 1;
}

static int supervise(int nfd, pid_t child) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigchld;
    sigaction(SIGCHLD, &sa, NULL); /* no SA_RESTART: poll must wake */
    long notifies = 0;
    char last_syscall[128] = "(none yet)";
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    for (;;) {
        int rc = reap(child, 0);
        if (rc >= 0) { fflush(g_log); return rc; }
        int slice_ms = 200;
        if (g_timeout_sec > 0) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            long elapsed = now.tv_sec - start.tv_sec;
            if (elapsed >= g_timeout_sec) {
                char why[256];
                snprintf(why, sizeof(why),
                         "no exit after %ds, %ld syscalls, last: %s",
                         g_timeout_sec, notifies, last_syscall);
                dump_proc_state(child, why);
                kill(child, SIGKILL);
                rc = reap(child, 1);
                fflush(g_log);
                return rc >= 0 ? rc : 124;
            }
        }
        struct pollfd pfd = { .fd = nfd, .events = POLLIN };
        int pr = poll(&pfd, 1, slice_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "skernel: poll notify fd: %s\n", strerror(errno));
            kill(child, SIGKILL);
            return reap(child, 1);
        }
        if (pr == 0) continue; /* slice expired: re-check child/watchdog */
        if (pfd.revents & (POLLHUP | POLLERR)) {
            /* All tracees gone. Do NOT block in RECV here: v1 hung
             * forever in RECV after the guest died instantly. */
            rc = reap(child, 1);
            fflush(g_log);
            return rc >= 0 ? rc : 1;
        }
        if (!(pfd.revents & POLLIN)) continue;
        struct seccomp_notif req;
        memset(&req, 0, sizeof(req));
        if (ioctl(nfd, SECCOMP_IOCTL_NOTIF_RECV, &req) < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            if (errno == ENOENT) { /* tracee died racing us */
                rc = reap(child, 1);
                fflush(g_log);
                return rc >= 0 ? rc : 1;
            }
            fprintf(stderr, "skernel: NOTIF_RECV: %s\n", strerror(errno));
            kill(child, SIGKILL);
            return reap(child, 1);
        }
        notifies++;
        int nr = req.data.nr;
        snprintf(last_syscall, sizeof(last_syscall), "%s (nr %d)",
                 syscall_name(nr), nr);
        if (notifies <= 20 || notifies % 100 == 0)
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
        if (nr == __NR_openat) handle_openat(nfd, &req, req.pid, 0);
        else if (nr == __NR_openat2) handle_openat(nfd, &req, req.pid, 1);
        else if (nr == __NR_faccessat || nr == __NR_faccessat2 ||
                 nr == __NR_newfstatat || nr == __NR_statx ||
                 nr == __NR_readlinkat)
            handle_path_op(nfd, &req, req.pid);
        else if (nr == __NR_execve || nr == __NR_execveat) {
            char path[PATH_MAX] = "?";
            child_read_str(req.pid,
                           nr == __NR_execve ? req.data.args[0]
                                             : req.data.args[1],
                           path, sizeof(path));
            fprintf(g_log, "  execve(%s) -> -ENOSYS (P1 limitation)\n", path);
            respond(nfd, &req, 0, -ENOSYS, 0);
        } else {
            respond(nfd, &req, 0, 0, SECCOMP_USER_NOTIF_FLAG_CONTINUE);
        }
        fflush(g_log);
    }
}

/* ------------------------------------------------------------------ */
/* child: load guest, install filter, jump                             */
/* ------------------------------------------------------------------ */
extern char **environ;

static int install_filter(int ctrl_sock) {
    /* Trap every syscall to the supervisor (logging + path rewriting);
     * supervisor CONTINUEs what it does not handle. The only exceptions
     * are sendmsg/read on the control socket itself, which the child
     * needs after installing the filter to hand over the listener fd
     * and wait for the go signal (otherwise it deadlocks against the
     * supervisor, which is still waiting for that fd). */
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
                 offsetof(struct seccomp_data, arch)),
#if defined(__aarch64__)
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0),
#elif defined(__x86_64__)
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
#endif
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        /* if nr == sendmsg or read, check arg0 == ctrl_sock */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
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

__attribute__((noreturn)) static void jump_to(uintptr_t entry, uintptr_t sp) {
    /* Pin sp/entry to registers the asm does not clobber. v1 used plain
     * "r" constraints: gcc allocated entry to x0, then "mov x0, xzr"
     * zeroed it and "br x0" jumped to address 0 -- guest died with
     * SIGSEGV before its first syscall (Edge 70, 2026-12-18). */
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
#else
#error "unsupported arch"
#endif
    __builtin_unreachable();
}

static void child_run(int sock, const char *guest_prog, char **guest_argv,
                      int guest_argc) {
    char *host_prog = resolve_guest(guest_prog, 0);
    if (!host_prog) die("guest prog must be absolute guest path");
    struct loaded prog = load_elf(host_prog);
    struct loaded interp = prog;
    if (prog.interp[0]) {
        char *host_interp = resolve_guest(prog.interp, 0);
        if (!host_interp) die("interp must be absolute guest path");
        interp = load_elf(host_interp);
        free(host_interp);
    }
    free(host_prog);

    /* Build the initial stack: strings at top, then auxv/envp/argv. */
    size_t stack_size = 8 * 1024 * 1024;
    char *stack = mmap(NULL, stack_size, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (stack == MAP_FAILED) die("mmap stack");
    char *sp = stack + stack_size;
    /* random bytes for AT_RANDOM */
    sp -= 16;
    int rfd = open("/dev/urandom", O_RDONLY);
    if (rfd >= 0) { (void)!read(rfd, sp, 16); close(rfd); }
    uintptr_t at_random = (uintptr_t)sp;
    /* env strings */
    int envc = 0;
    while (environ[envc]) envc++;
    char **env_ptrs = malloc(sizeof(char *) * (envc + 2));
    for (int i = 0; i < envc; i++) {
        size_t l = strlen(environ[i]) + 1;
        sp -= l;
        memcpy(sp, environ[i], l);
        env_ptrs[i] = sp;
    }
    const char *extra_env = "ANDROID_ROOT=/system";
    sp -= strlen(extra_env) + 1;
    memcpy(sp, extra_env, strlen(extra_env) + 1);
    env_ptrs[envc++] = sp;
    /* argv strings */
    char **arg_ptrs = malloc(sizeof(char *) * guest_argc);
    for (int i = guest_argc - 1; i >= 0; i--) {
        size_t l = strlen(guest_argv[i]) + 1;
        sp -= l;
        memcpy(sp, guest_argv[i], l);
        arg_ptrs[i] = sp;
    }
    sp = (char *)((uintptr_t)sp & ~0xfUL);
    /* auxv pairs + envp + argv + argc, 16-byte aligned at argc */
    struct { uintptr_t type, val; } auxv[] = {
        { AT_PHDR, prog.phdr }, { AT_PHENT, sizeof(Elf64_Phdr) },
        { AT_PHNUM, (uintptr_t)prog.phnum },
        { AT_PAGESZ, (uintptr_t)sysconf(_SC_PAGESIZE) },
        { AT_BASE, prog.interp[0] ? interp.base : 0 },
        { AT_FLAGS, 0 }, { AT_ENTRY, prog.entry },
        { AT_UID, (uintptr_t)getuid() }, { AT_EUID, (uintptr_t)geteuid() },
        { AT_GID, (uintptr_t)getgid() }, { AT_EGID, (uintptr_t)getegid() },
        { AT_SECURE, 0 }, { AT_RANDOM, at_random },
        { AT_HWCAP, getauxval(AT_HWCAP) },
        { AT_HWCAP2, getauxval(AT_HWCAP2) },
        { AT_CLKTCK, (uintptr_t)sysconf(_SC_CLK_TCK) },
        { AT_EXECFN, (uintptr_t)arg_ptrs[0] },
        { AT_SYSINFO_EHDR, getauxval(AT_SYSINFO_EHDR) },
        { AT_NULL, 0 },
    };
    int naux = sizeof(auxv) / sizeof(auxv[0]);
    size_t words = 1 + guest_argc + 1 + envc + 1 + 2 * naux;
    if (words % 2) sp -= sizeof(uintptr_t); /* keep argc 16B aligned */
    sp -= words * sizeof(uintptr_t);
    uintptr_t *w = (uintptr_t *)sp;
    int k = 0;
    w[k++] = guest_argc;
    for (int i = 0; i < guest_argc; i++) w[k++] = (uintptr_t)arg_ptrs[i];
    w[k++] = 0;
    for (int i = 0; i < envc; i++) w[k++] = (uintptr_t)env_ptrs[i];
    w[k++] = 0;
    for (int i = 0; i < naux; i++) { w[k++] = auxv[i].type; w[k++] = auxv[i].val; }

    fprintf(stderr,
            "skernel: child %d loaded prog base=%#lx entry=%#lx phdr=%#lx "
            "interp base=%#lx entry=%#lx sp=%p\n",
            getpid(), (unsigned long)prog.base, (unsigned long)prog.entry,
            (unsigned long)prog.phdr, (unsigned long)interp.base,
            (unsigned long)interp.entry, (void *)sp);
    if (g_no_seccomp) {
        fprintf(stderr, "skernel: --no-seccomp: jumping to guest directly\n");
        close(sock);
        jump_to(interp.entry, (uintptr_t)sp);
    }
    /* NOTE: no stdio/syscalls between install_filter and send_fd --
     * write() would trap to a supervisor that has no listener yet
     * and deadlock (found in v2 host test). */
    fprintf(stderr, "skernel: installing seccomp filter, then jumping\n");
    int nfd = install_filter(sock);
    if (send_fd(sock, nfd) < 0) die("send notify fd");
    char go;
    if (read(sock, &go, 1) != 1) die("wait go");
    close(sock);   /* trapped + CONTINUEd by supervisor */
    close(nfd);    /* guest must not inherit the listener */
    jump_to(interp.entry, (uintptr_t)sp);
}

int main(int argc, char **argv) {
    g_log = stderr;
    setvbuf(stderr, NULL, _IOLBF, 0);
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
        } else if (!strcmp(argv[i], "--no-seccomp")) {
            g_no_seccomp = 1;
            i += 1;
        } else break;
    }
    if (argc - i < 2) {
        fprintf(stderr,
                "usage: skernel [--log FILE] [--timeout SEC] [--no-seccomp] "
                "ROOTFS GUEST_PROG [ARGS...]\n");
        return 2;
    }
    g_rootfs = argv[i];
    const char *guest_prog = argv[i + 1];
    char **guest_argv = &argv[i + 1];
    int guest_argc = argc - (i + 1);

    int socks[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, socks) < 0) die("socketpair");
    pid_t child = fork();
    if (child < 0) die("fork");
    if (child == 0) {
        close(socks[0]);
        child_run(socks[1], guest_prog, guest_argv, guest_argc);
        _exit(127);
    }
    close(socks[1]);
    fprintf(stderr, "skernel: supervisor pid %d, guest child pid %d, "
            "timeout %ds\n", getpid(), child, g_timeout_sec);
    if (g_no_seccomp) {
        close(socks[0]);
        /* no supervisor: just reap with watchdog */
        struct timespec start;
        clock_gettime(CLOCK_MONOTONIC, &start);
        for (;;) {
            int rc = reap(child, 0);
            if (rc >= 0) return rc;
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            if (g_timeout_sec > 0 &&
                now.tv_sec - start.tv_sec >= g_timeout_sec) {
                dump_proc_state(child, "no-seccomp watchdog");
                kill(child, SIGKILL);
                return reap(child, 1);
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
