/* P4a v2 app-domain capability probe: nostdlib, raw syscalls only.
 * Why: v1 (glibc static-pie) died exit=159 (SIGSYS) with zero output
 * in untrusted_app — glibc startup calls set_robust_list(99)/rseq(293)
 * before main, and Android's app seccomp filter traps both. This probe
 * has no libc startup at all: _start writes a marker immediately, then
 * runs exactly ONE named test per process invocation so a SIGSYS kill
 * isolates the syscall. A SIGSYS handler reports si_syscall and exits
 * 42 instead of dying silently. Original code. */
typedef unsigned long u64;
typedef long i64;

#define SYS_write 64
#define SYS_exit_group 94
#define SYS_set_tid_address 96
#define SYS_set_robust_list 99
#define SYS_rt_sigaction 134
#define SYS_rt_sigreturn 139
#define SYS_prctl 167
#define SYS_clone 220
#define SYS_execve 221
#define SYS_mmap 222
#define SYS_mprotect 226
#define SYS_munmap 215
#define SYS_wait4 260
#define SYS_process_vm_readv 270
#define SYS_process_vm_writev 271
#define SYS_memfd_create 279
#define SYS_rseq 293
#define SYS_membarrier 283
#define SYS_clone3 435
#define SYS_pidfd_open 434
#define SYS_pidfd_getfd 438
#define SYS_seccomp 277
#define SYS_socketpair 199
#define SYS_pipe2 59
#define SYS_read 63
#define SYS_close 57
#define SYS_ftruncate 46
#define SYS_ioctl 29
#define SYS_sendmsg 211
#define SYS_recvmsg 212
#define SYS_kill 129
#define SYS_getpid 172
#define SYS_getuid 174
#define SYS_nanosleep 101

static i64 sc6(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 x8 __asm__("x8") = n;
    register i64 x0 __asm__("x0") = a;
    register i64 x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c;
    register i64 x3 __asm__("x3") = d;
    register i64 x4 __asm__("x4") = e;
    register i64 x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2),
                     "r"(x3), "r"(x4), "r"(x5) : "memory");
    return x0;
}
#define sc(n, a, b, c) sc6(n, a, b, c, 0, 0, 0)

static int slen(const char *s) { int n = 0; while (s[n]) n++; return n; }
static void put(const char *s) { sc(SYS_write, 2, (i64)s, slen(s)); }
static void putnum(i64 v) {
    char buf[24]; int i = 23; buf[i] = 0;
    if (v == 0) { put("0"); return; }
    int neg = v < 0; if (neg) v = -v;
    while (v) { buf[--i] = '0' + (v % 10); v /= 10; }
    if (neg) buf[--i] = '-';
    put(buf + i);
}
static int seq(const char *a, const char *b) {
    while (*a && *a == *b) { a++; b++; }
    return *a == *b;
}

/* SIGSYS handler: report trapped syscall number, exit 42. */
struct siginfo_min { int signo, err, code, pad; u64 call_addr; int syscall_nr, arch; };
static void sigsys_handler(int sig, struct siginfo_min *si, void *uc) {
    (void)sig; (void)uc;
    put("P4A-PROBE SIGSYS trapped syscall=");
    putnum(si ? si->syscall_nr : -1);
    put("\n");
    sc(SYS_exit_group, 42, 0, 0);
}
static void restorer(void);
__asm__(".globl restorer\nrestorer:\n mov x8, #139\n svc #0\n");
struct k_sigaction {
    void *handler; u64 flags; void *restorer; u64 mask[2];
};
static void install_sigsys(void) {
    struct k_sigaction sa;
    sa.handler = (void *)sigsys_handler;
    sa.flags = 0x04000000 /* SA_RESTORER */ | 4 /* SA_SIGINFO */;
    sa.restorer = (void *)restorer;
    sa.mask[0] = sa.mask[1] = 0;
    i64 r = sc6(SYS_rt_sigaction, 31 /* SIGSYS */, (i64)&sa, 0, 8, 0, 0);
    put("P4A-PROBE sigsys_handler_install ret=");
    putnum(r); put("\n");
}

static void report(const char *name, i64 r) {
    put("P4A-PROBE "); put(name);
    if (r >= 0) { put(" OK ret="); putnum(r); }
    else { put(" FAIL errno="); putnum(-r); }
    put("\n");
}

static char stackbuf[65536];
/* clone with child entry function (raw clone + parent frame is unsafe:
 * child SP is the new stack but x29 still points at parent frame). */
static i64 clone_fn(void (*fn)(void *), void *arg) {
    i64 pid;
    register void *x19 __asm__("x19") = (void *)fn;
    register void *x20 __asm__("x20") = arg;
    register i64 x0 __asm__("x0") = 17;
    register i64 x1 __asm__("x1") = (i64)(stackbuf + sizeof(stackbuf) - 16);
    register i64 x8 __asm__("x8") = SYS_clone;
    __asm__ volatile(
        "svc #0\n"
        "cbnz x0, 1f\n"
        "mov x0, x20\n"
        "blr x19\n"
        "mov x8, #94\n"
        "svc #0\n"
        "1:\n"
        : "+r"(x0)
        : "r"(x1), "r"(x8), "r"(x19), "r"(x20)
        : "x2", "x3", "x4", "x5", "x6", "x7", "memory");
    pid = x0;
    return pid;
}


static int g_sock[2];
static void seccomp_child(void *unused) {
    (void)unused;
    sc(SYS_close, g_sock[0], 0, 0);
    sc6(SYS_prctl, 38, 1, 0, 0, 0, 0);
    static struct { unsigned short code; unsigned char jt, jf; unsigned int k; }
        f[4] = {
            { 0x20, 0, 0, 0 },
            { 0x15, 0, 1, SYS_getpid },
            { 0x06, 0, 0, 0x7fc00000 },
            { 0x06, 0, 0, 0x7fff0000 },
        };
    struct { unsigned short len; void *filter; } prog = { 4, f };
    i64 listener = sc(SYS_seccomp, 1, 8, (i64)&prog);
    i64 msg = listener < 0 ? listener : 0;
    sc(SYS_write, g_sock[1], (i64)&msg, 8);
    if (listener < 0) sc(SYS_exit_group, 2, 0, 0);
    char buf[1] = { 'L' };
    struct iovec { void *base; u64 len; } iov = { buf, 1 };
    char ctrl[32];
    struct msghdr {
        void *name; int namelen; struct iovec *iov; int iovlen;
        void *control; u64 controllen; int flags;
    } mh = { 0, 0, &iov, 1, ctrl, sizeof(ctrl), 0 };
    *(u64 *)ctrl = 16 + 4;
    *(int *)(ctrl + 8) = 1;
    *(int *)(ctrl + 12) = 1;
    *(int *)(ctrl + 16) = (int)listener;
    sc6(SYS_sendmsg, g_sock[1], (i64)&mh, 0, 0, 0, 0);
    i64 p = sc(SYS_getpid, 0, 0, 0);
    sc(SYS_write, g_sock[1], (i64)&p, 8);
    sc(SYS_exit_group, 0, 0, 0);
}

int probe_main(int argc, char **argv) {
    put("P4A-PROBE start (nostdlib) pid=");
    putnum(sc(SYS_getpid, 0, 0, 0));
    put(" uid="); putnum(sc(SYS_getuid, 0, 0, 0)); put("\n");
    install_sigsys();
    const char *t = argc > 1 ? argv[1] : "hello";
    put("P4A-PROBE test="); put(t); put("\n");

    if (seq(t, "hello")) {
        put("P4A-PROBE hello OK\n");
    } else if (seq(t, "set_robust_list")) {
        static char head[24];
        report(t, sc(SYS_set_robust_list, (i64)head, 24, 0));
    } else if (seq(t, "rseq")) {
        static char area[32];
        report(t, sc6(SYS_rseq, (i64)area, 32, 0, 0x53053053, 0, 0));
    } else if (seq(t, "membarrier")) {
        report(t, sc(SYS_membarrier, 0, 0, 0));
    } else if (seq(t, "memfd_create")) {
        report(t, sc(SYS_memfd_create, (i64)"p4a", 0, 0));
    } else if (seq(t, "memfd_exec")) {
        i64 fd = sc(SYS_memfd_create, (i64)"p4a", 0, 0);
        if (fd < 0) { report("memfd_create", fd); return 0; }
        report("memfd_ftruncate", sc(SYS_ftruncate, fd, 4096, 0));
        i64 p = sc6(SYS_mmap, 0, 4096, 1|2|4, 1 /*MAP_SHARED*/, fd, 0);
        report("memfd_mmap_prot_exec", p < 0 && p > -4096 ? p : 0);
        if (p < 0 && p > -4096) {
            p = sc6(SYS_mmap, 0, 4096, 1|2, 1, fd, 0);
            report("memfd_mmap_rw", p < 0 && p > -4096 ? p : 0);
            if (!(p < 0 && p > -4096))
                report("memfd_mprotect_exec", sc(SYS_mprotect, p, 4096, 1|4));
        }
    } else if (seq(t, "anon_exec")) {
        i64 p = sc6(SYS_mmap, 0, 4096, 1|2|4, 2|0x20, -1, 0);
        report(t, p < 0 && p > -4096 ? p : 0);
    } else if (seq(t, "clone")) {
        /* clone(SIGCHLD, stack) child exits 7 */
        i64 pid = sc6(SYS_clone, 17, (i64)(stackbuf + sizeof(stackbuf)), 0, 0, 0, 0);
        if (pid == 0) sc(SYS_exit_group, 7, 0, 0);
        report("clone", pid);
        if (pid > 0) { int st; sc6(SYS_wait4, pid, (i64)&st, 0, 0, 0, 0);
                       put("P4A-PROBE clone child status="); putnum(st); put("\n"); }
    } else if (seq(t, "clone3")) {
        static u64 args[11];
        args[0] = 17; /* exit_signal in flags low? clone3: flags, pidfd, child_tid, parent_tid, exit_signal, stack, stack_size... */
        args[4] = 17;
        args[5] = (u64)stackbuf; args[6] = sizeof(stackbuf);
        i64 pid = sc(SYS_clone3, (i64)args, sizeof(args), 0);
        if (pid == 0) sc(SYS_exit_group, 7, 0, 0);
        report(t, pid);
        if (pid > 0) { int st; sc6(SYS_wait4, pid, (i64)&st, 0, 0, 0, 0); }
    } else if (seq(t, "pidfd_open") || seq(t, "pidfd_getfd") ||
               seq(t, "process_vm_readv") || seq(t, "process_vm_writev")) {
        int pipefd[2];
        i64 r = sc(SYS_pipe2, (i64)pipefd, 0, 0);
        if (r < 0) { report("pipe2", r); return 0; }
        i64 pid = sc6(SYS_clone, 17, (i64)(stackbuf + sizeof(stackbuf)), 0, 0, 0, 0);
        if (pid == 0) {
            struct { i64 sec, nsec; } ts = { 5, 0 };
            sc(SYS_nanosleep, (i64)&ts, 0, 0);
            sc(SYS_exit_group, 0, 0, 0);
        }
        if (pid < 0) { report("clone", pid); return 0; }
        if (seq(t, "pidfd_open")) {
            report(t, sc(SYS_pidfd_open, pid, 0, 0));
        } else if (seq(t, "pidfd_getfd")) {
            i64 pfd = sc(SYS_pidfd_open, pid, 0, 0);
            report("pidfd_open", pfd);
            if (pfd >= 0) report(t, sc(SYS_pidfd_getfd, pfd, 1, 0));
        } else {
            static char buf[16];
            struct iovec { void *base; u64 len; } local = { buf, 16 }, remote = { buf, 16 };
            i64 nr = seq(t, "process_vm_readv") ? SYS_process_vm_readv
                                                 : SYS_process_vm_writev;
            report(t, sc6(nr, pid, (i64)&local, 1, (i64)&remote, 1, 0));
        }
        sc(SYS_kill, pid, 9, 0);
        int st; sc6(SYS_wait4, pid, (i64)&st, 0, 0, 0, 0);
    } else if (seq(t, "seccomp_notify")) {
        i64 r = sc6(SYS_socketpair, 1, 1, 0, (i64)g_sock, 0, 0);
        if (r < 0) { report("socketpair", r); return 0; }
        i64 pid = clone_fn(seccomp_child, 0);
        if (pid < 0) { report("clone", pid); return 0; }
        sc(SYS_close, g_sock[1], 0, 0);
        i64 child_msg = -999;
        i64 rd = sc(SYS_read, g_sock[0], (i64)&child_msg, 8);
        put("P4A-PROBE seccomp child_msg_read="); putnum(rd); put("\n");
        report("seccomp_notify_install", child_msg);
        if (child_msg == 0) {
            char buf[1]; char ctrl[32];
            struct iovec { void *base; u64 len; } iov = { buf, 1 };
            struct msghdr {
                void *name; int namelen; struct iovec *iov; int iovlen;
                void *control; u64 controllen; int flags;
            } mh = { 0, 0, &iov, 1, ctrl, sizeof(ctrl), 0 };
            i64 rr = sc6(SYS_recvmsg, g_sock[0], (i64)&mh, 0, 0, 0, 0);
            int listener = rr > 0 ? *(int *)(ctrl + 16) : -1;
            put("P4A-PROBE seccomp_listener_fd="); putnum(listener); put("\n");
            if (listener >= 0) {
                static char req[8192];
                i64 r2 = sc(SYS_ioctl, listener, (i64)0xc0502100UL, (i64)req);
                report("seccomp_notif_recv", r2);
                if (r2 == 0) {
                    static char resp[32];
                    *(u64 *)resp = *(u64 *)req;
                    *(i64 *)(resp + 8) = 424242;
                    *(int *)(resp + 16) = 0;
                    *(unsigned int *)(resp + 20) = 0;
                    report("seccomp_notif_send",
                           sc(SYS_ioctl, listener, (i64)0xc0182101UL, (i64)resp));
                    i64 p = -1;
                    sc(SYS_read, g_sock[0], (i64)&p, 8);
                    put("P4A-PROBE trapped_getpid_value="); putnum(p);
                    put(" (want 424242)\n");
                }
            }
        }
        int st; sc6(SYS_wait4, pid, (i64)&st, 0, 0, 0, 0);
    } else if (seq(t, "execve_self")) {
        /* argv[2] = own path */
        char *args[4];
        args[0] = argv[2]; args[1] = "hello"; args[2] = argv[2]; args[3] = 0;
        char *envp[1] = { 0 };
        report(t, sc(SYS_execve, (i64)argv[2], (i64)args, (i64)envp));
    } else if (seq(t, "prctl_no_new_privs")) {
        report(t, sc6(SYS_prctl, 38, 1, 0, 0, 0, 0));
    } else {
        put("P4A-PROBE unknown test\n");
        return 3;
    }
    put("P4A-PROBE done test="); put(t); put("\n");
    return 0;
}

__asm__(".globl _start\n_start:\n"
        " ldr x0, [sp]\n"
        " add x1, sp, #8\n"
        " bl probe_main\n"
        " mov x8, #94\n"
        " svc #0\n");
