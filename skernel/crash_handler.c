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
