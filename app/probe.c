/* P4a app-domain capability probe: run as own process from
 * nativeLibraryDir inside untrusted_app. Each check prints a distinct
 * marker so a failure names the exact mechanism that app domain denies.
 * Original code. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_memfd_create
#define __NR_memfd_create 279
#endif
#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif
#ifndef SECCOMP_IOCTL_NOTIF_RECV
#define SECCOMP_IOCTL_NOTIF_RECV 0xc0502100
#endif

static void report(const char *name, int ok, int err) {
    printf("P4A-PROBE %s %s", name, ok ? "OK" : "FAIL");
    if (!ok) printf(" errno=%d (%s)", err, strerror(err));
    printf("\n");
    fflush(stdout);
}

int main(void) {
    printf("P4A-PROBE start pid=%d uid=%d\n", getpid(), getuid());
    fflush(stdout);

    /* memfd + mmap PROT_EXEC (guest library delivery depends on it) */
    int mfd = syscall(__NR_memfd_create, "p4a", 0);
    if (mfd < 0) {
        report("memfd_create", 0, errno);
    } else {
        report("memfd_create", 1, 0);
        if (ftruncate(mfd, 4096) != 0) {
            report("memfd_ftruncate", 0, errno);
        } else {
            void *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                           MAP_SHARED, mfd, 0);
            if (p == MAP_FAILED) {
                report("memfd_mmap_prot_exec", 0, errno);
                p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
                if (p == MAP_FAILED) {
                    report("memfd_mmap_rw", 0, errno);
                } else {
                    report("memfd_mmap_rw", 1, 0);
                    int r = mprotect(p, 4096, PROT_READ | PROT_EXEC);
                    report("memfd_mprotect_exec", r == 0, errno);
                    munmap(p, 4096);
                }
            } else {
                report("memfd_mmap_prot_exec", 1, 0);
                munmap(p, 4096);
            }
        }
        close(mfd);
    }

    /* anonymous execmem */
    void *a = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    report("anon_mmap_prot_exec", a != MAP_FAILED, errno);
    if (a != MAP_FAILED) munmap(a, 4096);

    /* pidfd_getfd on own child (binder fd passing depends on it) */
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        report("pipe", 0, errno);
    } else {
        pid_t child = fork();
        if (child == 0) {
            close(pipefd[0]);
            char c = 'x';
            (void)!write(pipefd[1], &c, 1);
            sleep(5);
            _exit(0);
        }
        close(pipefd[1]);
        char c;
        (void)!read(pipefd[0], &c, 1);
        int pfd = syscall(__NR_pidfd_open, child, 0);
        if (pfd < 0) {
            report("pidfd_open", 0, errno);
        } else {
            report("pidfd_open", 1, 0);
            int got = syscall(__NR_pidfd_getfd, pfd, pipefd[0] == 0 ? 1 : 1, 0);
            /* child's fd 1 is inherited stdout; any valid fd proves the call */
            report("pidfd_getfd", got >= 0, errno);
            if (got >= 0) close(got);
            close(pfd);
        }
        kill(child, 9);
        waitpid(child, NULL, 0);
        close(pipefd[0]);
    }

    /* seccomp-notify: child installs USER_NOTIF filter trapping getpid,
     * parent receives the notification and answers it. This is the core
     * skernel mechanism; if app domain denies it, P4a is dead here. */
    int sock[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sock) != 0) {
        report("socketpair", 0, errno);
        printf("P4A-PROBE done\n");
        return 0;
    }
    pid_t child = fork();
    if (child == 0) {
        close(sock[0]);
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        struct sock_filter filt[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getpid, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog prog = { .len = 4, .filter = filt };
        int listener = syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER,
                               SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
        if (listener < 0) {
            int e = errno;
            (void)!write(sock[1], &e, sizeof(e));
            _exit(2);
        }
        int ok = 0;
        (void)!write(sock[1], &ok, sizeof(ok));
        /* send listener fd */
        char buf[1] = { 'L' };
        struct iovec iov = { buf, 1 };
        char ctrl[CMSG_SPACE(sizeof(int))];
        struct msghdr msg = { 0 };
        msg.msg_iov = &iov; msg.msg_iovlen = 1;
        msg.msg_control = ctrl; msg.msg_controllen = sizeof(ctrl);
        struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS;
        c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &listener, sizeof(int));
        sendmsg(sock[1], &msg, 0);
        pid_t p = getpid(); /* trapped */
        (void)!write(sock[1], &p, sizeof(p));
        _exit(0);
    }
    close(sock[1]);
    int child_err = -1;
    if (read(sock[0], &child_err, sizeof(child_err)) != (ssize_t)sizeof(child_err)) {
        report("seccomp_notify_install", 0, errno);
    } else if (child_err != 0) {
        report("seccomp_notify_install", 0, child_err);
    } else {
        report("seccomp_notify_install", 1, 0);
        char buf[1];
        struct iovec iov = { buf, 1 };
        char ctrl[CMSG_SPACE(sizeof(int))];
        struct msghdr msg = { 0 };
        msg.msg_iov = &iov; msg.msg_iovlen = 1;
        msg.msg_control = ctrl; msg.msg_controllen = sizeof(ctrl);
        int listener = -1;
        if (recvmsg(sock[0], &msg, 0) > 0) {
            struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
            if (c && c->cmsg_type == SCM_RIGHTS)
                memcpy(&listener, CMSG_DATA(c), sizeof(int));
        }
        report("seccomp_listener_fd_pass", listener >= 0, errno);
        if (listener >= 0) {
            struct seccomp_notif req;
            memset(&req, 0, sizeof(req));
            int r = ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, &req);
            report("seccomp_notif_recv", r == 0, errno);
            if (r == 0) {
                struct seccomp_notif_resp resp;
                memset(&resp, 0, sizeof(resp));
                resp.id = req.id;
                resp.val = 424242;
                resp.flags = 0;
                r = ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &resp);
                report("seccomp_notif_send", r == 0, errno);
                pid_t p = -1;
                (void)!read(sock[0], &p, sizeof(p));
                printf("P4A-PROBE trapped_getpid_value=%d (want 424242)\n", p);
                fflush(stdout);
            }
            close(listener);
        }
    }
    waitpid(child, NULL, 0);
    close(sock[0]);
    printf("P4A-PROBE done\n");
    fflush(stdout);
    return 0;
}
