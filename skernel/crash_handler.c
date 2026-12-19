/* LD_PRELOAD SIGSEGV/SIGABRT reporter for guest app_process:
 * prints fault addr + pc/lr/sp to stderr, then re-raises. */
#define _GNU_SOURCE
/* no signal.h: glibc struct sigaction (152B) != bionic (32B) */
#define SIGSEGV 11
#define SIGBUS 7
#define SIGABRT 6
#define SA_SIGINFO 4
#define SIG_DFL ((void *)0)
typedef struct { int si_signo; int si_errno; int si_code; char _pad[116]; void *si_addr; } siginfo_t;
void *signal(int, void *);
int raise(int);
#include <ucontext.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>

static void puthex(unsigned long v) {
    char buf[19]; buf[0]='0'; buf[1]='x';
    for (int i = 0; i < 16; i++) {
        int d = (v >> (60 - 4*i)) & 0xf;
        buf[2+i] = d < 10 ? '0'+d : 'a'+d-10;
    }
    buf[18] = '\n';
    (void)!write(2, buf, 19);
}
static void handler(int sig, siginfo_t *si, void *uc_) {
    ucontext_t *uc = uc_;
    const char *m = "SKERNEL-CRASH sig=";
    (void)!write(2, m, strlen(m)); puthex(sig);
    m = "SKERNEL-CRASH fault="; (void)!write(2, m, strlen(m));
    puthex((unsigned long)si->si_addr);
    m = "SKERNEL-CRASH pc="; (void)!write(2, m, strlen(m));
    puthex(uc->uc_mcontext.pc);
    m = "SKERNEL-CRASH lr="; (void)!write(2, m, strlen(m));
    puthex(uc->uc_mcontext.regs[30]);
    m = "SKERNEL-CRASH sp="; (void)!write(2, m, strlen(m));
    puthex(uc->uc_mcontext.sp);
    m = "SKERNEL-CRASH x0="; (void)!write(2, m, strlen(m));
    puthex(uc->uc_mcontext.regs[0]);
    m = "SKERNEL-CRASH x1="; (void)!write(2, m, strlen(m));
    puthex(uc->uc_mcontext.regs[1]);
    signal(sig, SIG_DFL);
    raise(sig);
    _exit(128 + sig);
}
/* Bionic struct sigaction is 32 bytes: flags@0, handler@8,
 * mask@16 (8-byte sigset), restorer@24 -- verified in guest
 * libc sigaction disassembly. Glibc headers give 152 bytes;
 * using them here memset 152B over the caller's 32B struct
 * and smashed its stack canary (fix32 stack corruption). */
struct bionic_sigaction {
    int flags; int _pad;
    void *handler;
    unsigned long mask;
    void *restorer;
};
__attribute__((constructor)) static void init(void) {
    struct bionic_sigaction sa; memset(&sa, 0, sizeof(sa));
    sa.handler = (void *)handler;
    sa.flags = SA_SIGINFO;
    sigaction(SIGSEGV, (void *)&sa, NULL);
    sigaction(SIGBUS, (void *)&sa, NULL);
    sigaction(SIGABRT, (void *)&sa, NULL);
    const char *m = "SKERNEL-CRASH handler installed\n";
    (void)!write(2, m, strlen(m));
}

/* Interpose sigaction: signal 34 (libandroidio
 * AsynchronousCloseMonitor) fails ENOENT on device even with
 * supervisor faking rt_sigaction(34), so the syscall likely
 * never reaches the supervisor (host app seccomp errno).
 * Pretend success for 34; forward others raw. */
struct kernel_sigaction {
    void *handler;
    unsigned long flags;
    void *restorer;
    unsigned long mask[2];
};
int sigaction(int sig, const void *act_, void *old_) {
    const struct bionic_sigaction *act = act_;
    struct bionic_sigaction *old = old_;
    if (sig == 34) {
        if (old) memset(old, 0, sizeof(*old));
        const char *m = "SKERNEL-CRASH sigaction(34) faked fix33\n";
        (void)!write(2, m, strlen(m));
        return 0;
    }
    struct kernel_sigaction kact, kold;
    memset(&kact, 0, sizeof(kact));
    if (act) {
        kact.handler = act->handler;
        kact.flags = act->flags;
        kact.mask[0] = act->mask;
    }
    long r;
    register long x8 __asm__("x8") = 134;
    register long x0 __asm__("x0") = sig;
    register long x1 __asm__("x1") = act ? (long)&kact : 0;
    register long x2 __asm__("x2") = old ? (long)&kold : 0;
    register long x3 __asm__("x3") = 8;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1),
                     "r"(x2), "r"(x3) : "memory");
    r = x0;
    if (r < 0) return -1;
    if (old) {
        memset(old, 0, sizeof(*old));
        old->handler = kold.handler;
        old->flags = (int)kold.flags;
        old->mask = kold.mask[0];
    }
    return 0;
}
