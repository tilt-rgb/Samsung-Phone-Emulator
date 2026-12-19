/* LD_PRELOAD SIGSEGV/SIGABRT reporter for guest app_process:
 * prints fault addr + pc/lr/sp to stderr, then re-raises. */
#define _GNU_SOURCE
#include <signal.h>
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
__attribute__((constructor)) static void init(void) {
    struct sigaction sa; memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGABRT, &sa, NULL);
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
int sigaction(int sig, const struct sigaction *act,
              struct sigaction *old) {
    if (sig == 34) {
        if (old) memset(old, 0, sizeof(*old));
        const char *m = "SKERNEL-CRASH sigaction(34) faked\n";
        (void)!write(2, m, strlen(m));
        return 0;
    }
    struct kernel_sigaction kact, kold;
    memset(&kact, 0, sizeof(kact));
    if (act) {
        kact.handler = (void *)act->sa_sigaction;
        kact.flags = act->sa_flags;
        memcpy(kact.mask, &act->sa_mask, sizeof(kact.mask));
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
        old->sa_sigaction = kold.handler;
        old->sa_flags = kold.flags;
        memcpy(&old->sa_mask, kold.mask, sizeof(kold.mask));
    }
    return 0;
}
