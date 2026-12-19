/* binder_test: original raw-protocol test for the skernel binder
 * shim. One binary, forks a server child; parent acts as client.
 * Exercises: supervisor IServiceManager registry (add/get/check/list),
 * sync transaction echo with fd passing both ways, oneway, death
 * notification, ping/interface transactions, SELinux context lie.
 * Runs as a guest program under skernel (x86_64 VM or aarch64
 * device); static, no libc binder library involved. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#define IOC(dir, type, nr, size) \
    (((unsigned)(dir) << 30) | ((unsigned)(size) << 16) | \
     ((unsigned)(type) << 8) | (unsigned)(nr))
struct binder_write_read {
    int64_t write_size, write_consumed;
    uint64_t write_buffer;
    int64_t read_size, read_consumed;
    uint64_t read_buffer;
};
struct binder_txn_data {
    union { uint32_t handle; uint64_t ptr; } target;
    uint64_t cookie;
    uint32_t code, flags;
    int32_t sender_pid;
    uint32_t sender_euid;
    uint64_t data_size, offsets_size;
    union { struct { uint64_t buffer, offsets; } ptr; uint8_t buf[16]; } data;
};
struct flat_binder_object {
    uint32_t type, flags;
    union { uint64_t binder; uint32_t handle; } u;
    uint64_t cookie;
};
struct binder_fd_object {
    uint32_t type, pad_flags, fd, pad;
    uint64_t cookie;
};
struct binder_ptr_cookie { uint64_t ptr, cookie; };
/* Packed UAPI: sizeof 12, cookie at offset 4 (not ptr_cookie). */
struct binder_handle_cookie { uint32_t handle; uint64_t cookie; }
    __attribute__((packed));

#define BINDER_WRITE_READ IOC(3, 'b', 1, sizeof(struct binder_write_read))
#define BINDER_SET_MAX_THREADS IOC(1, 'b', 5, 4) /* __u32, kernel UAPI */
#define BINDER_SET_CONTEXT_MGR_EXT IOC(1, 'b', 13, sizeof(struct flat_binder_object))
#define BINDER_VERSION IOC(3, 'b', 9, 4)
#define BC_TRANSACTION IOC(1, 'c', 0, sizeof(struct binder_txn_data))
#define BC_REPLY IOC(1, 'c', 1, sizeof(struct binder_txn_data))
#define BC_FREE_BUFFER IOC(1, 'c', 3, 8)
#define BC_ACQUIRE IOC(1, 'c', 5, 4)
#define BC_INCREFS_DONE IOC(1, 'c', 8, sizeof(struct binder_ptr_cookie))
#define BC_ACQUIRE_DONE IOC(1, 'c', 9, sizeof(struct binder_ptr_cookie))
#define BC_ENTER_LOOPER IOC(0, 'c', 12, 0) /* _IO, UAPI */
#define BC_INCREFS IOC(1, 'c', 4, 4)
#define BC_REQUEST_DEATH_NOTIFICATION \
    IOC(1, 'c', 14, sizeof(struct binder_handle_cookie))
#define BC_CLEAR_DEATH_NOTIFICATION \
    IOC(1, 'c', 15, sizeof(struct binder_handle_cookie))
#define BC_DEAD_BINDER_DONE IOC(1, 'c', 16, 8)
#define BR_TRANSACTION IOC(2, 'r', 2, sizeof(struct binder_txn_data))
#define BR_REPLY IOC(2, 'r', 3, sizeof(struct binder_txn_data))
#define BR_DEAD_REPLY IOC(0, 'r', 5, 0) /* _IO, UAPI */
#define BR_TRANSACTION_COMPLETE IOC(0, 'r', 6, 0) /* _IO, UAPI */
#define BR_INCREFS IOC(2, 'r', 7, sizeof(struct binder_ptr_cookie))
#define BR_ACQUIRE IOC(2, 'r', 8, sizeof(struct binder_ptr_cookie))
#define BR_RELEASE IOC(2, 'r', 9, sizeof(struct binder_ptr_cookie))
#define BR_DECREFS IOC(2, 'r', 10, sizeof(struct binder_ptr_cookie))
#define BR_NOOP IOC(0, 'r', 12, 0) /* _IO, UAPI */
#define BR_SPAWN_LOOPER IOC(0, 'r', 13, 0) /* _IO, UAPI */
#define BR_DEAD_BINDER IOC(2, 'r', 15, 8)
#define BR_CLEAR_DEATH_NOTIFICATION_DONE IOC(2, 'r', 16, 8)
#define BR_FAILED_REPLY IOC(0, 'r', 17, 0) /* _IO, UAPI */
#define BR_TRANSACTION_SEC_CTX IOC(2, 'r', 2, sizeof(struct binder_txn_data) + 8)
#define BINDER_TYPE_BINDER 0x73622a85U
#define BINDER_TYPE_HANDLE 0x73682a85U
#define BINDER_TYPE_FD 0x66642a85U
#define TF_ONE_WAY 1
#define PING_TRANSACTION 0x5f504e47U
#define INTERFACE_TRANSACTION 0x5f4e5446U

static int g_fd;
static long g_last_write_consumed;
static int g_failures;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("FAIL: "); printf(__VA_ARGS__); \
                   printf(" (errno=%s)\n", strerror(errno)); \
                   g_failures++; } \
    else { printf("ok: "); printf(__VA_ARGS__); printf("\n"); } \
    fflush(stdout); \
} while (0)

/* --- parcel helpers --- */
struct parcel {
    unsigned char data[4096];
    size_t size;
    uint64_t offsets[8];
    size_t noffsets;
};
static void p_i32(struct parcel *p, int32_t v) {
    memcpy(p->data + p->size, &v, 4);
    p->size += 4;
}
static void p_string16(struct parcel *p, const char *s) {
    size_t len = strlen(s);
    p_i32(p, (int32_t)len);
    size_t bytes = ((len + 1) * 2 + 3) & ~(size_t)3;
    memset(p->data + p->size, 0, bytes);
    for (size_t i = 0; i < len; i++) p->data[p->size + i * 2] = s[i];
    p->size += bytes;
}
static void p_token(struct parcel *p, const char *iface) {
    p_i32(p, (int32_t)0x80000000);
    p_i32(p, -1);
    p_i32(p, 0x53595354);
    p_string16(p, iface);
}
static void p_binder_obj(struct parcel *p, uint64_t ptr, uint64_t cookie) {
    struct flat_binder_object o = { 0 };
    o.type = BINDER_TYPE_BINDER;
    o.flags = 0x100;
    o.u.binder = ptr;
    o.cookie = cookie;
    p->offsets[p->noffsets++] = p->size;
    memcpy(p->data + p->size, &o, sizeof(o));
    p->size += sizeof(o);
    p_i32(p, 12); /* stability SYSTEM */
}
static void p_fd_obj(struct parcel *p, int fd) {
    struct binder_fd_object o = { 0 };
    o.type = BINDER_TYPE_FD;
    o.fd = fd;
    p->offsets[p->noffsets++] = p->size;
    memcpy(p->data + p->size, &o, sizeof(o));
    p->size += sizeof(o);
}
struct reader { const unsigned char *data; size_t size, pos; };
static int32_t r_i32(struct reader *r) {
    int32_t v = 0;
    if (r->pos + 4 <= r->size) memcpy(&v, r->data + r->pos, 4);
    r->pos += 4;
    return v;
}
static int r_string16(struct reader *r, char *out, size_t cap) {
    int32_t len = r_i32(r);
    if (len < 0) { out[0] = 0; return -1; }
    size_t n = 0;
    for (int32_t i = 0; i < len && n + 1 < cap; i++)
        out[n++] = r->data[r->pos + i * 2];
    out[n] = 0;
    r->pos += ((size_t)(len + 1) * 2 + 3) & ~(size_t)3;
    return 0;
}

/* --- driver helpers --- */
static unsigned char g_rbuf[8192];
static int write_read(const unsigned char *w, size_t wsize,
                      unsigned char *r, size_t rsize, size_t *rused) {
    struct binder_write_read wr = { 0 };
    wr.write_size = wsize;
    wr.write_buffer = (uint64_t)w;
    wr.read_size = rsize;
    wr.read_buffer = (uint64_t)r;
    int rc = ioctl(g_fd, BINDER_WRITE_READ, &wr);
    if (rc < 0) return -1;
    *rused = wr.read_consumed;
    g_last_write_consumed = wr.write_consumed;
    return 0;
}

/* Pending BC commands queued by BR handling (ref dones etc). */
static unsigned char g_pending[4096];
static size_t g_pending_len;
static void queue_cmd(uint32_t bc, const void *arg, size_t arglen) {
    memcpy(g_pending + g_pending_len, &bc, 4);
    g_pending_len += 4;
    if (arglen) {
        memcpy(g_pending + g_pending_len, arg, arglen);
        g_pending_len += arglen;
    }
}
static uint64_t g_dead_cookie_seen;
/* fix86: count ptr_cookie ref BRs (INCREFS/ACQUIRE/RELEASE/DECREFS)
 * and remember the last ptr/cookie, for the registry-ref test. */
static int g_ref_br_count[4];
static uint64_t g_ref_br_ptr, g_ref_br_cookie;

/* Strict BR stream validator, mimicking libbinder talkWithDriver
 * parsing: every command must be known, exactly sized, and the
 * stream must end exactly at read_consumed (no trailing garbage,
 * no truncation). Raw test previously tolerated extra/unknown
 * BRs, which hid stream corruption libbinder rejects with
 * "*** BAD COMMAND ... received from Binder driver". */
static void validate_br_stream(const unsigned char *r, size_t len,
                               const char *where) {
    size_t pos = 0;
    int saw_complete = 0, saw_reply = 0;
    while (pos < len) {
        if (pos + 4 > len) {
            printf("FAIL: BR stream %s truncated at %zu/%zu\n",
                   where, pos, len);
            g_failures++;
            return;
        }
        uint32_t br;
        memcpy(&br, r + pos, 4);
        size_t n;
        if (br == BR_TRANSACTION || br == BR_REPLY)
            n = 4 + sizeof(struct binder_txn_data);
        else if (br == BR_TRANSACTION_SEC_CTX)
            n = 4 + sizeof(struct binder_txn_data) + 8;
        else if (br == BR_INCREFS || br == BR_ACQUIRE ||
                 br == BR_RELEASE || br == BR_DECREFS)
            n = 4 + sizeof(struct binder_ptr_cookie);
        else if (br == BR_DEAD_BINDER ||
                 br == BR_CLEAR_DEATH_NOTIFICATION_DONE)
            n = 12;
        else if (br == BR_TRANSACTION_COMPLETE || br == BR_NOOP ||
                 br == BR_SPAWN_LOOPER || br == BR_DEAD_REPLY ||
                 br == BR_FAILED_REPLY)
            n = 4;
        else {
            printf("FAIL: BR stream %s unknown BR %#x at %zu\n",
                   where, br, pos);
            g_failures++;
            return;
        }
        if (br == BR_TRANSACTION_COMPLETE) {
            if (saw_reply) {
                printf("FAIL: BR stream %s COMPLETE after REPLY\n",
                       where);
                g_failures++;
            }
            saw_complete = 1;
        }
        if (br == BR_REPLY) saw_reply = 1;
        (void)saw_complete;
        if (pos + n > len) {
            printf("FAIL: BR stream %s cmd %#x overruns %zu/%zu\n",
                   where, br, pos + n, len);
            g_failures++;
            return;
        }
        pos += n;
    }
}

/* Handle non-transaction BRs; returns bytes consumed, sets *done
 * when a BR_REPLY/DEAD/FAILED was copied to reply parcel. */
static size_t handle_br(const unsigned char *r, size_t len,
                        struct parcel *reply, int *done) {
    uint32_t br;
    memcpy(&br, r, 4);
    if (br == BR_TRANSACTION_COMPLETE || br == BR_NOOP ||
        br == BR_SPAWN_LOOPER)
        return 4;
    if (br == BR_INCREFS || br == BR_ACQUIRE || br == BR_RELEASE ||
        br == BR_DECREFS) {
        struct binder_ptr_cookie pc;
        memcpy(&pc, r + 4, sizeof(pc));
        g_ref_br_count[br == BR_INCREFS ? 0 : br == BR_ACQUIRE ? 1 :
                       br == BR_RELEASE ? 2 : 3]++;
        g_ref_br_ptr = pc.ptr;
        g_ref_br_cookie = pc.cookie;
        if (br == BR_INCREFS) queue_cmd(BC_INCREFS_DONE, &pc, sizeof(pc));
        if (br == BR_ACQUIRE) queue_cmd(BC_ACQUIRE_DONE, &pc, sizeof(pc));
        return 4 + sizeof(pc);
    }
    if (br == BR_CLEAR_DEATH_NOTIFICATION_DONE)
        return 12;
    if (br == BR_DEAD_BINDER) {
        uint64_t cookie;
        memcpy(&cookie, r + 4, 8);
        g_dead_cookie_seen = cookie;
        queue_cmd(BC_DEAD_BINDER_DONE, &cookie, 8);
        return 12;
    }
    if (br == BR_REPLY) {
        struct binder_txn_data tr;
        memcpy(&tr, r + 4, sizeof(tr));
        reply->size = tr.data_size < sizeof(reply->data)
                          ? tr.data_size : sizeof(reply->data);
        memcpy(reply->data, (void *)tr.data.ptr.buffer, reply->size);
        reply->noffsets = tr.offsets_size / 8;
        if (reply->noffsets > 8) reply->noffsets = 8;
        memcpy(reply->offsets, (void *)tr.data.ptr.offsets,
               reply->noffsets * 8);
        uint64_t buf = tr.data.ptr.buffer;
        queue_cmd(BC_FREE_BUFFER, &buf, 8);
        *done = 1;
        return 4 + sizeof(tr);
    }
    if (br == BR_DEAD_REPLY || br == BR_FAILED_REPLY) {
        *done = br == BR_DEAD_REPLY ? 2 : 3;
        return 4;
    }
    printf("binder_test: unknown BR %#x len %zu\n", br, len);
    return len;
}

/* Synchronous transact; returns 0 ok, 2 dead, 3 failed, -1 error. */
static int transact(uint32_t handle, uint32_t code, struct parcel *in,
                    struct parcel *reply, int oneway) {
    unsigned char w[8192];
    size_t wlen = 0;
    memcpy(w, g_pending, g_pending_len);
    wlen += g_pending_len;
    g_pending_len = 0;
    uint32_t bc = BC_TRANSACTION;
    struct binder_txn_data tr = { 0 };
    tr.target.handle = handle;
    tr.code = code;
    tr.flags = oneway ? TF_ONE_WAY : 0;
    tr.data_size = in->size;
    tr.offsets_size = in->noffsets * 8;
    tr.data.ptr.buffer = (uint64_t)in->data;
    tr.data.ptr.offsets = (uint64_t)in->offsets;
    memcpy(w + wlen, &bc, 4);
    wlen += 4;
    memcpy(w + wlen, &tr, sizeof(tr));
    wlen += sizeof(tr);
    int done = 0;
    reply->size = 0;
    reply->noffsets = 0;
    for (int iter = 0; iter < 100 && !done; iter++) {
        size_t rused = 0;
        if (write_read(w, wlen, g_rbuf, sizeof(g_rbuf), &rused) < 0)
            return -1;
        validate_br_stream(g_rbuf, rused, "transact");
        wlen = 0;
        size_t pos = 0;
        int saw_complete = 0;
        while (pos + 4 <= rused) {
            uint32_t br;
            memcpy(&br, g_rbuf + pos, 4);
            if (br == BR_TRANSACTION_COMPLETE) saw_complete = 1;
            pos += handle_br(g_rbuf + pos, rused - pos, reply, &done);
            if (done) break;
        }
        if (oneway && saw_complete) return 0;
        /* flush queued dones on next round */
        memcpy(w, g_pending, g_pending_len);
        wlen = g_pending_len;
        g_pending_len = 0;
    }
    return done == 1 ? 0 : done;
}

static void *g_binder_map;
static int open_binder(void) {
    g_fd = open("/dev/binder", O_RDWR | O_CLOEXEC);
    if (g_fd < 0) return -1;
    int32_t version = 0;
    if (ioctl(g_fd, BINDER_VERSION, &version) < 0 || version != 8) {
        printf("binder_test: version ioctl -> %d errno=%s\n", version,
               strerror(errno));
        return -1;
    }
    uint32_t max_threads = 15;
    if (ioctl(g_fd, BINDER_SET_MAX_THREADS, &max_threads) < 0)
        printf("binder_test: SET_MAX_THREADS: %s\n", strerror(errno));
    void *map = mmap(NULL, 128 * 1024, PROT_READ,
                     MAP_PRIVATE | MAP_NORESERVE, g_fd, 0);
    if (map == MAP_FAILED) {
        printf("binder_test: mmap binder fd: %s\n", strerror(errno));
        return -1;
    }
    g_binder_map = map;
    return 0;
}

/* Idle binder fd must NOT poll ready (memfd backing made
 * servicemanager's Looper spin on device); epoll likewise. */
static int poll_idle_ok(void) {
    struct pollfd pfd = { .fd = g_fd, .events = POLLIN };
    int pr = poll(&pfd, 1, 200);
    if (pr != 0) {
        printf("binder_test: idle poll -> %d revents=%#x (want 0)\n",
               pr, pfd.revents);
        return -1;
    }
    int ep = epoll_create1(EPOLL_CLOEXEC);
    if (ep < 0) return -1;
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = g_fd };
    if (epoll_ctl(ep, EPOLL_CTL_ADD, g_fd, &ev) < 0) {
        printf("binder_test: epoll_ctl binder: %s\n", strerror(errno));
        close(ep);
        return -1;
    }
    struct epoll_event out;
    int er = epoll_wait(ep, &out, 1, 200);
    close(ep);
    if (er != 0) {
        printf("binder_test: idle epoll_wait -> %d (want 0)\n", er);
        return -1;
    }
    return 0;
}

static char g_server_obj;
#define SERVER_PTR ((uint64_t)&g_server_obj)

static void server_main(int ready_pipe, const char *svc_name) {
    if (open_binder() < 0) _exit(2);
    /* addService("test.echo", this) via supervisor registry */
    struct parcel in = { 0 }, reply = { 0 };
    p_token(&in, "android.os.IServiceManager");
    p_string16(&in, svc_name);
    p_binder_obj(&in, SERVER_PTR, SERVER_PTR);
    p_i32(&in, 0); /* allowIsolated */
    p_i32(&in, 8); /* dumpPriority DEFAULT */
    int rc = transact(0, 3, &in, &reply, 0);
    if (rc != 0) {
        printf("server: addService rc=%d\n", rc);
        _exit(3);
    }
    printf("server: registered %s\n", svc_name);
    fflush(stdout);
    if (write(ready_pipe, "R", 1) != 1) _exit(4);
    /* looper */
    unsigned char w[4096];
    size_t wlen = 0;
    uint32_t bc = BC_ENTER_LOOPER;
    memcpy(w, &bc, 4);
    wlen = 4;
    for (;;) {
        /* Block in poll like servicemanager's Looper: must wake
         * when a transaction/cmd queues, not spin when idle. */
        if (wlen == 0 && g_pending_len == 0) {
            struct pollfd pfd = { .fd = g_fd, .events = POLLIN };
            int pr = poll(&pfd, 1, 10000);
            if (pr <= 0 || !(pfd.revents & POLLIN)) {
                printf("server: poll binder -> %d revents=%#x %s\n",
                       pr, pfd.revents, strerror(errno));
                _exit(6);
            }
        }
        memcpy(w + wlen, g_pending, g_pending_len);
        wlen += g_pending_len;
        g_pending_len = 0;
        size_t rused = 0;
        if (write_read(w, wlen, g_rbuf, sizeof(g_rbuf), &rused) < 0) {
            printf("server: write_read: %s\n", strerror(errno));
            _exit(5);
        }
        wlen = 0;
        size_t pos = 0;
        while (pos + 4 <= rused) {
            uint32_t br;
            memcpy(&br, g_rbuf + pos, 4);
            if (br == BR_TRANSACTION) {
                struct binder_txn_data tr;
                memcpy(&tr, g_rbuf + pos + 4, sizeof(tr));
                printf("server: txn code=%u from pid=%d uid=%u\n",
                       tr.code, tr.sender_pid, tr.sender_euid);
                fflush(stdout);
                if (tr.code == 99) _exit(0); /* die on request */
                struct parcel rin = { 0 };
                rin.size = tr.data_size;
                memcpy(rin.data, (void *)tr.data.ptr.buffer, rin.size);
                rin.noffsets = tr.offsets_size / 8;
                memcpy(rin.offsets, (void *)tr.data.ptr.offsets,
                       rin.noffsets * 8);
                struct reader rd = { rin.data, rin.size, 0 };
                char iface[128], msg[128];
                r_i32(&rd); r_i32(&rd); r_i32(&rd);
                r_string16(&rd, iface, sizeof(iface));
                r_string16(&rd, msg, sizeof(msg));
                /* fd object: read "ping" from it */
                char fdbuf[64] = "";
                if (rin.noffsets >= 1) {
                    struct binder_fd_object fo;
                    memcpy(&fo, rin.data + rin.offsets[0], sizeof(fo));
                    ssize_t n = read(fo.fd, fdbuf, sizeof(fdbuf) - 1);
                    if (n > 0) fdbuf[n] = 0;
                    close(fo.fd);
                }
                uint64_t buf = tr.data.ptr.buffer;
                queue_cmd(BC_FREE_BUFFER, &buf, 8);
                if (!(tr.flags & TF_ONE_WAY)) {
                    struct parcel out = { 0 };
                    p_i32(&out, 0); /* no exception */
                    char combined[256];
                    snprintf(combined, sizeof(combined), "echo:%s:%s",
                             msg, fdbuf);
                    p_string16(&out, combined);
                    int pipefd[2];
                    if (pipe(pipefd) == 0) {
                        if (write(pipefd[1], "pong", 4) < 0) {}
                        close(pipefd[1]);
                        p_fd_obj(&out, pipefd[0]);
                    }
                    unsigned char rw[8192];
                    size_t rwlen = 0;
                    memcpy(rw, g_pending, g_pending_len);
                    rwlen += g_pending_len;
                    g_pending_len = 0;
                    uint32_t rbc = BC_REPLY;
                    struct binder_txn_data rtr = { 0 };
                    rtr.data_size = out.size;
                    rtr.offsets_size = out.noffsets * 8;
                    rtr.data.ptr.buffer = (uint64_t)out.data;
                    rtr.data.ptr.offsets = (uint64_t)out.offsets;
                    memcpy(rw + rwlen, &rbc, 4);
                    rwlen += 4;
                    memcpy(rw + rwlen, &rtr, sizeof(rtr));
                    rwlen += sizeof(rtr);
                    size_t rused2 = 0;
                    write_read(rw, rwlen, g_rbuf, sizeof(g_rbuf), &rused2);
                    /* rused2 commands handled next loop iteration by
                     * reprocessing: simplify, expect TRANSACTION_COMPLETE */
                    if (pipefd[0] >= 0) close(pipefd[0]);
                }
                pos += 4 + sizeof(tr);
            } else {
                int done = 0;
                struct parcel dummy = { 0 };
                pos += handle_br(g_rbuf + pos, rused - pos, &dummy, &done);
            }
        }
    }
}

/* --- servicemanager-shaped context manager test ---
 * Claimer process: main thread claims context manager and sits in
 * epoll on the binder fd (Looper shape: on ready, flush-only
 * WRITE_READ with read_size 0), a threadpool thread blocks in
 * WRITE_READ and answers transactions. Parent then listServices
 * via handle 0, which must route to the claimer, not the
 * supervisor registry. Guards the on-device servicemanager spin:
 * epoll must not stay ready / flush must not loop. */
static int g_ctx_fd;
static volatile int g_ctx_flushes;
static void *ctx_threadpool(void *arg) {
    (void)arg;
    unsigned char w[4096], r[8192];
    size_t wlen = 0;
    uint32_t bc = BC_ENTER_LOOPER;
    memcpy(w, &bc, 4);
    wlen = 4;
    for (;;) {
        /* parcel data is read by supervisor via process_vm_readv;
         * force stores to materialize before the ioctl */
        __asm__ volatile("" ::: "memory");
        struct binder_write_read wr = { 0 };
        wr.write_size = wlen;
        wr.write_buffer = (uint64_t)w;
        wr.read_size = sizeof(r);
        wr.read_buffer = (uint64_t)r;
        if (ioctl(g_ctx_fd, BINDER_WRITE_READ, &wr) < 0) {
            printf("ctx: threadpool write_read: %s\n", strerror(errno));
            fflush(stdout);
            return NULL;
        }
        wlen = 0;
        size_t pos = 0;
        while (pos + 4 <= (size_t)wr.read_consumed) {
            uint32_t br;
            memcpy(&br, r + pos, 4);
            if (br == BR_TRANSACTION || br == BR_TRANSACTION_SEC_CTX) {
                struct binder_txn_data tr;
                memcpy(&tr, r + pos + 4, sizeof(tr));
                printf("ctx: txn code=%u target.ptr=%#llx from %d\n",
                       tr.code, (unsigned long long)tr.target.ptr,
                       tr.sender_pid);
                /* Kernel delivers handle-0 txns with the context
                 * object's ptr/cookie; 0/0 makes libbinder skip
                 * onTransact (empty servicemanager table). */
                if (tr.target.ptr != SERVER_PTR ||
                    tr.cookie != SERVER_PTR) {
                    printf("FAIL: ctx target ptr/cookie %#llx/%#llx "
                           "want %#llx\n",
                           (unsigned long long)tr.target.ptr,
                           (unsigned long long)tr.cookie,
                           (unsigned long long)SERVER_PTR);
                    fflush(stdout);
                    _exit(8);
                }
                if (br == BR_TRANSACTION_SEC_CTX) {
                    uint64_t ctx_addr;
                    memcpy(&ctx_addr, r + pos + 4 + sizeof(tr), 8);
                    printf("ctx: secctx=%s\n", (const char *)ctx_addr);
                    fflush(stdout);
                }
                fflush(stdout);
                uint64_t buf = tr.data.ptr.buffer;
                uint32_t fbc = BC_FREE_BUFFER;
                memcpy(w + wlen, &fbc, 4); wlen += 4;
                memcpy(w + wlen, &buf, 8); wlen += 8;
                if (!(tr.flags & TF_ONE_WAY)) {
                    /* heap parcel like libbinder (stack parcel
                     * stores were being lost before supervisor
                     * read them via process_vm_readv) */
                    struct parcel *out = calloc(1, sizeof(*out));
                    p_i32(out, 0); /* exception */
                    if (tr.code == 4) { /* listServices */
                        p_i32(out, 1);
                        p_string16(out, "manager");
                    }
                    uint32_t rbc = BC_REPLY;
                    struct binder_txn_data rtr = { 0 };
                    rtr.data_size = out->size;
                    rtr.offsets_size = out->noffsets * 8;
                    rtr.data.ptr.buffer = (uint64_t)out->data;
                    rtr.data.ptr.offsets = (uint64_t)out->offsets;
                    memcpy(w + wlen, &rbc, 4); wlen += 4;
                    memcpy(w + wlen, &rtr, sizeof(rtr));
                    wlen += sizeof(rtr);
                    /* leak out: supervisor reads it during ioctl */
                }
                pos += 4 + sizeof(tr) +
                       (br == BR_TRANSACTION_SEC_CTX ? 8 : 0);
            } else if (br == BR_INCREFS || br == BR_ACQUIRE ||
                       br == BR_RELEASE || br == BR_DECREFS) {
                struct binder_ptr_cookie pc;
                memcpy(&pc, r + pos + 4, sizeof(pc));
                uint32_t done_bc = br == BR_INCREFS ? BC_INCREFS_DONE
                                                    : BC_ACQUIRE_DONE;
                if (br == BR_INCREFS || br == BR_ACQUIRE) {
                    memcpy(w + wlen, &done_bc, 4); wlen += 4;
                    memcpy(w + wlen, &pc, sizeof(pc));
                    wlen += sizeof(pc);
                }
                pos += 4 + sizeof(pc);
            } else {
                pos += 4; /* COMPLETE/NOOP/SPAWN_LOOPER */
            }
        }
    }
}
static void ctx_claimer_main(int ready_pipe) {
    g_ctx_fd = open("/dev/binder", O_RDWR | O_CLOEXEC);
    if (g_ctx_fd < 0) _exit(2);
    int32_t version = 0;
    ioctl(g_ctx_fd, BINDER_VERSION, &version);
    uint32_t max_threads = 15;
    ioctl(g_ctx_fd, BINDER_SET_MAX_THREADS, &max_threads);
    void *map = mmap(NULL, 128 * 1024, PROT_READ,
                     MAP_PRIVATE | MAP_NORESERVE, g_ctx_fd, 0);
    if (map == MAP_FAILED) _exit(3);
    struct flat_binder_object obj = { 0 };
    obj.flags = 0x100 | 0x1000; /* ACCEPTS_FDS | TXN_SECURITY_CTX */
    obj.u.binder = SERVER_PTR;
    obj.cookie = SERVER_PTR;
    if (ioctl(g_ctx_fd, BINDER_SET_CONTEXT_MGR_EXT, &obj) < 0) {
        printf("ctx: SET_CONTEXT_MGR_EXT: %s\n", strerror(errno));
        fflush(stdout);
        _exit(4);
    }
    pthread_t th;
    if (pthread_create(&th, NULL, ctx_threadpool, NULL) != 0)
        _exit(5);
    printf("ctx: claimed context manager, threadpool running\n");
    fflush(stdout);
    if (write(ready_pipe, "R", 1) != 1) _exit(6);
    /* Looper shape: epoll binder fd; on ready, flush-only
     * WRITE_READ (read_size 0). Count flushes: a readiness bug
     * spins here (servicemanager on device). */
    int ep = epoll_create1(EPOLL_CLOEXEC);
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = g_ctx_fd };
    epoll_ctl(ep, EPOLL_CTL_ADD, g_ctx_fd, &ev);
    for (;;) {
        struct epoll_event out;
        int er = epoll_wait(ep, &out, 1, 10000);
        if (er <= 0) continue;
        g_ctx_flushes++;
        if (g_ctx_flushes > 1000) {
            printf("ctx: SPIN epoll flushes=%d\n", g_ctx_flushes);
            fflush(stdout);
            _exit(7);
        }
        struct binder_write_read wr = { 0 };
        ioctl(g_ctx_fd, BINDER_WRITE_READ, &wr);
    }
}

/* Looper-thread affinity probe: a second thread in
 * getAndExecuteCommand shape (BC_ENTER_LOOPER + reads) must
 * never receive the main thread's TRANSACTION_COMPLETE/REPLY.
 * executeCommand does not handle COMPLETE -> BAD COMMAND +
 * looper abort on device. */
static volatile int g_affinity_stop;
static volatile int g_affinity_bad;
static void *affinity_looper(void *arg) {
    (void)arg;
    int fd = open("/dev/binder", O_RDWR | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) { g_affinity_bad = 2; return NULL; }
    uint32_t bc = BC_ENTER_LOOPER;
    int first = 1;
    while (!g_affinity_stop) {
        unsigned char r[1024];
        struct binder_write_read wr = { 0 };
        wr.write_size = first ? 4 : 0;
        wr.write_buffer = (uint64_t)&bc;
        wr.read_size = sizeof(r);
        wr.read_buffer = (uint64_t)r;
        first = 0;
        if (ioctl(fd, BINDER_WRITE_READ, &wr) == 0 &&
            wr.read_consumed >= 4) {
            size_t pos = 0;
            while (pos + 4 <= (size_t)wr.read_consumed) {
                uint32_t br;
                memcpy(&br, r + pos, 4);
                if (br == BR_TRANSACTION_COMPLETE || br == BR_REPLY ||
                    br == BR_DEAD_REPLY || br == BR_FAILED_REPLY)
                    g_affinity_bad = 1;
                /* skip by known sizes; unknown = bad stream */
                if (br == BR_TRANSACTION || br == BR_REPLY)
                    pos += 4 + sizeof(struct binder_txn_data);
                else if (br == BR_TRANSACTION_SEC_CTX)
                    pos += 4 + sizeof(struct binder_txn_data) + 8;
                else if (br == BR_INCREFS || br == BR_ACQUIRE ||
                         br == BR_RELEASE || br == BR_DECREFS)
                    pos += 4 + sizeof(struct binder_ptr_cookie);
                else if (br == BR_DEAD_BINDER) pos += 12;
                else if (br == BR_TRANSACTION_COMPLETE ||
                         br == BR_NOOP || br == BR_SPAWN_LOOPER ||
                         br == BR_DEAD_REPLY || br == BR_FAILED_REPLY)
                    pos += 4;
                else { g_affinity_bad = 3; break; }
            }
        }
        usleep(5000);
    }
    close(fd);
    return NULL;
}

static int register_mode(void) {
    /* Register a service with whoever owns handle 0 (real
     * servicemanager in p3-test) from a child, then list/check
     * from this process: separates registration failure from
     * caller-visibility filtering. "power" has a plat
     * service_contexts entry, unlike an invented name. */
    int ready[2];
    if (pipe(ready) < 0) return 1;
    pid_t server = fork();
    if (server == 0) {
        close(ready[0]);
        server_main(ready[1], "power");
        _exit(0);
    }
    close(ready[1]);
    char ch;
    if (read(ready[0], &ch, 1) != 1) {
        printf("register: server did not register\n");
        return 1;
    }
    if (open_binder() < 0) return 1;
    struct parcel in = { 0 }, reply = { 0 };
    p_token(&in, "android.os.IServiceManager");
    p_i32(&in, 8); /* dumpPriority */
    int rc = transact(0, 4, &in, &reply, 0);
    printf("register: listServices rc=%d bytes=%zu ints=%d %d\n", rc,
           reply.size,
           reply.size >= 4 ? *(int32_t *)reply.data : -99,
           reply.size >= 8 ? *(int32_t *)(reply.data + 4) : -99);
    /* dump printable ASCII runs (service names are UTF-16) */
    for (size_t i = 0; i + 1 < reply.size; i++) {
        if (reply.data[i] >= 32 && reply.data[i] < 127 &&
            reply.data[i + 1] == 0) {
            char name[128]; size_t n = 0;
            while (i + 1 < reply.size && reply.data[i] >= 32 &&
                   reply.data[i] < 127 && reply.data[i + 1] == 0 &&
                   n < sizeof(name) - 1) {
                name[n++] = reply.data[i];
                i += 2;
            }
            name[n] = 0;
            if (n > 2) printf("register: service: %s\n", name);
        }
    }
    const char *names[] = { "power", "manager" };
    for (int k = 0; k < 2; k++) {
        struct parcel cin = { 0 }, creply = { 0 };
        p_token(&cin, "android.os.IServiceManager");
        p_string16(&cin, names[k]);
        rc = transact(0, 2, &cin, &creply, 0);
        printf("register: checkService %s rc=%d bytes=%zu "
               "offsets=%zu ints=%d %d %d\n", names[k], rc,
               creply.size, creply.noffsets,
               creply.size >= 4 ? *(int32_t *)creply.data : -99,
               creply.size >= 8 ? *(int32_t *)(creply.data + 4) : -99,
               creply.size >= 12 ? *(int32_t *)(creply.data + 8) : -99);
    }
    kill(server, SIGKILL);
    return 0;
}


/* libselinux selinux_check_access() protocol probe, exactly as
 * servicemanager drives it: discover class/perm indices under
 * /sys/fs/selinux/class/, then write "scon tcon class perm" to
 * /sys/fs/selinux/access and read back
 * "allowed decided auditallow auditdeny seqno flags" (hex).
 * Regression: class index files were tagged as query fds and
 * read back EOF, so every check_access denied. */
static int read_file_str(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0) return -1;
    buf[n] = 0;
    return (int)n;
}
static int selinux_probe(void) {
    char buf[256];
    if (read_file_str("/sys/fs/selinux/enforce", buf, sizeof(buf)) <= 0 ||
        buf[0] != '1') {
        printf("FAIL: selinux enforce read: '%s'\n", buf);
        return -1;
    }
    int cls = -1, perm_add = -1, perm_find = -1, perm_list = -1;
    if (read_file_str("/sys/fs/selinux/class/service_manager/index",
                      buf, sizeof(buf)) > 0)
        cls = atoi(buf);
    if (read_file_str("/sys/fs/selinux/class/service_manager/perms/add",
                      buf, sizeof(buf)) > 0)
        perm_add = atoi(buf);
    if (read_file_str("/sys/fs/selinux/class/service_manager/perms/find",
                      buf, sizeof(buf)) > 0)
        perm_find = atoi(buf);
    if (read_file_str("/sys/fs/selinux/class/service_manager/perms/list",
                      buf, sizeof(buf)) > 0)
        perm_list = atoi(buf);
    printf("selinux probe: class=%d add=%d find=%d list=%d\n",
           cls, perm_add, perm_find, perm_list);
    if (cls <= 0 || perm_add <= 0 || perm_find <= 0 || perm_list <= 0)
        return -1;
    int fd = open("/sys/fs/selinux/access", O_RDWR);
    if (fd < 0) { printf("FAIL: selinux access open\n"); return -1; }
    char q[256];
    int qn = snprintf(q, sizeof(q),
                      "u:r:su:s0 u:object_r:power_service:s0 %d %d",
                      cls, 1 << (perm_add - 1));
    if (write(fd, q, qn) != qn) {
        printf("FAIL: selinux access write\n"); close(fd); return -1;
    }
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) { printf("FAIL: selinux access read\n"); return -1; }
    buf[n] = 0;
    unsigned allowed = 0, decided = 0;
    if (sscanf(buf, "%x %x", &allowed, &decided) != 2 ||
        !(allowed & (unsigned)(1 << (perm_add - 1)))) {
        printf("FAIL: selinux access denied: '%s'\n", buf);
        return -1;
    }
    printf("ok: selinux_check_access probe allowed=%x decided=%x\n",
           allowed, decided);
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "register"))
        return register_mode();
    /* SELinux context lie */
    char ctx[128] = "";
    int cfd = open("/proc/self/attr/current", O_RDONLY);
    if (cfd >= 0) {
        ssize_t n = read(cfd, ctx, sizeof(ctx) - 1);
        if (n > 0) ctx[n] = 0;
        close(cfd);
    }
    CHECK(strcmp(ctx, "u:r:su:s0") == 0,
          "selinux context lie: %s", ctx);
    CHECK(selinux_probe() == 0, "selinux access probe");

    int ready[2];
    if (pipe(ready) < 0) return 1;
    pid_t server = fork();
    if (server == 0) {
        close(ready[0]);
        server_main(ready[1], "test.echo");
        _exit(0);
    }
    close(ready[1]);
    char ch;
    if (read(ready[0], &ch, 1) != 1) {
        printf("FAIL: server did not register\n");
        return 1;
    }
    if (open_binder() < 0) {
        printf("FAIL: open_binder client\n");
        return 1;
    }
    printf("ok: client binder open+version+mmap\n");
    CHECK(poll_idle_ok() == 0,
          "idle binder fd poll/epoll not ready (blocks)");

    /* ping + interface on handle 0 */
    struct parcel in = { 0 }, reply = { 0 };
    int rc = transact(0, PING_TRANSACTION, &in, &reply, 0);
    CHECK(rc == 0, "ping servicemanager rc=%d", rc);
    memset(&in, 0, sizeof(in));
    rc = transact(0, INTERFACE_TRANSACTION, &in, &reply, 0);
    char desc[128] = "";
    if (rc == 0) {
        struct reader rd = { reply.data, reply.size, 0 };
        r_string16(&rd, desc, sizeof(desc));
    }
    CHECK(rc == 0 && strcmp(desc, "android.os.IServiceManager") == 0,
          "interface descriptor: %s", desc);

    /* Flush-only WRITE_READ (read_size=0, libbinder
     * talkWithDriver(false)): BRs generated by the write must
     * NOT be consumed; read_consumed must be 0 and the COMPLETE
     * must arrive on the next real read. Consuming it here made
     * libbinder parse a stale buffer -> BAD COMMAND on device. */
    {
        unsigned char w[256];
        size_t wlen = 0;
        uint32_t bc = BC_TRANSACTION;
        struct binder_txn_data tr = { 0 };
        tr.target.handle = 0;
        tr.code = PING_TRANSACTION;
        tr.flags = TF_ONE_WAY;
        memcpy(w, &bc, 4);
        wlen += 4;
        memcpy(w + wlen, &tr, sizeof(tr));
        wlen += sizeof(tr);
        size_t rused = 999;
        int frc = write_read(w, wlen, g_rbuf, 0, &rused);
        CHECK(frc == 0 && rused == 0,
              "flush read_size=0 read_consumed=%zu (want 0)", rused);
        rused = 0;
        frc = write_read(NULL, 0, g_rbuf, sizeof(g_rbuf), &rused);
        validate_br_stream(g_rbuf, rused, "flush-next-read");
        uint32_t first = 0;
        if (rused >= 4) memcpy(&first, g_rbuf, 4);
        CHECK(frc == 0 && first == BR_TRANSACTION_COMPLETE,
              "flush COMPLETE on next read first=%#x rused=%zu",
              first, rused);
        /* drain any extra BRs from that read */
        size_t pos = 0;
        int dummy_done = 0;
        struct parcel dummy = { 0 };
        while (pos + 4 <= rused)
            pos += handle_br(g_rbuf + pos, rused - pos, &dummy,
                             &dummy_done);
    }

    /* UAPI encoding sanity: these exact values are what
     * libbinder's switch matches. */
    CHECK(BR_TRANSACTION_COMPLETE == 0x7206 &&
          BC_ENTER_LOOPER == 0x630c &&
          BR_SPAWN_LOOPER == 0x720d &&
          BC_REQUEST_DEATH_NOTIFICATION == 0x400c630e &&
          BC_CLEAR_DEATH_NOTIFICATION == 0x400c630f &&
          sizeof(struct binder_handle_cookie) == 12,
          "BC/BR _IO encodings match kernel UAPI");

    /* Sync txn sent via flush (libbinder talkWithDriver shape
     * for listServices): REPLY generated by the registry must
     * be queued and delivered with COMPLETE on the next read,
     * not lost. On device this returned Found 0. */
    {
        unsigned char w[256];
        uint32_t bc = BC_TRANSACTION;
        struct binder_txn_data tr = { 0 };
        tr.target.handle = 0;
        tr.code = PING_TRANSACTION;
        memcpy(w, &bc, 4);
        memcpy(w + 4, &tr, sizeof(tr));
        size_t rused = 999;
        int frc = write_read(w, 4 + sizeof(tr), g_rbuf, 0, &rused);
        CHECK(frc == 0 && rused == 0, "flush sync ping queued");
        int saw_complete = 0, saw_reply = 0;
        for (int i = 0; i < 20 && !saw_reply; i++) {
            rused = 0;
            if (write_read(NULL, 0, g_rbuf, sizeof(g_rbuf),
                           &rused) < 0) { usleep(5000); continue; }
            validate_br_stream(g_rbuf, rused, "flush-sync");
            size_t pos = 0;
            int done = 0;
            struct parcel dummy = { 0 };
            while (pos + 4 <= rused) {
                uint32_t br;
                memcpy(&br, g_rbuf + pos, 4);
                if (br == BR_TRANSACTION_COMPLETE) saw_complete = 1;
                if (br == BR_REPLY) saw_reply = 1;
                pos += handle_br(g_rbuf + pos, rused - pos, &dummy,
                                 &done);
            }
        }
        CHECK(saw_complete && saw_reply,
              "flush sync ping COMPLETE+REPLY on next read "
              "(complete=%d reply=%d)", saw_complete, saw_reply);
    }

    /* Thread affinity: looper thread reading concurrently must
     * not steal main thread's COMPLETE/REPLY. */
    {
        g_affinity_stop = 0;
        g_affinity_bad = 0;
        pthread_t th;
        int prc = pthread_create(&th, NULL, affinity_looper, NULL);
        CHECK(prc == 0, "affinity looper thread started");
        usleep(50000); /* let it ENTER_LOOPER and start reading */
        unsigned char w[256];
        uint32_t bc = BC_TRANSACTION;
        struct binder_txn_data tr = { 0 };
        tr.target.handle = 0;
        tr.code = PING_TRANSACTION;
        memcpy(w, &bc, 4);
        memcpy(w + 4, &tr, sizeof(tr));
        size_t rused = 0;
        write_read(w, 4 + sizeof(tr), g_rbuf, 0, &rused); /* flush */
        usleep(100000); /* looper gets every chance to steal */
        int saw_complete = 0, saw_reply = 0;
        for (int i = 0; i < 40 && !saw_reply; i++) {
            rused = 0;
            if (write_read(NULL, 0, g_rbuf, sizeof(g_rbuf),
                           &rused) < 0) { usleep(5000); continue; }
            validate_br_stream(g_rbuf, rused, "affinity");
            size_t pos = 0;
            int done = 0;
            struct parcel dummy = { 0 };
            while (pos + 4 <= rused) {
                uint32_t br;
                memcpy(&br, g_rbuf + pos, 4);
                if (br == BR_TRANSACTION_COMPLETE) saw_complete = 1;
                if (br == BR_REPLY) saw_reply = 1;
                pos += handle_br(g_rbuf + pos, rused - pos, &dummy,
                                 &done);
            }
        }
        g_affinity_stop = 1;
        pthread_join(th, NULL);
        CHECK(saw_complete && saw_reply && !g_affinity_bad,
              "COMPLETE+REPLY stayed on sending tid "
              "(complete=%d reply=%d looper_bad=%d)",
              saw_complete, saw_reply, g_affinity_bad);
    }

    /* listServices contains test.echo */
    memset(&in, 0, sizeof(in));
    p_token(&in, "android.os.IServiceManager");
    p_i32(&in, 15);
    rc = transact(0, 4, &in, &reply, 0);
    int found = 0, count = -1;
    if (rc == 0) {
        struct reader rd = { reply.data, reply.size, 0 };
        r_i32(&rd); /* exception */
        count = r_i32(&rd);
        for (int i = 0; i < count; i++) {
            char name[160];
            r_string16(&rd, name, sizeof(name));
            printf("  service: %s\n", name);
            if (strcmp(name, "test.echo") == 0) found = 1;
        }
    }
    CHECK(rc == 0 && found, "listServices count=%d contains test.echo",
          count);

    /* checkService missing -> null */
    memset(&in, 0, sizeof(in));
    p_token(&in, "android.os.IServiceManager");
    p_string16(&in, "test.missing");
    rc = transact(0, 2, &in, &reply, 0);
    uint64_t nullbinder = 1;
    if (rc == 0 && reply.noffsets >= 1) {
        struct flat_binder_object o;
        memcpy(&o, reply.data + reply.offsets[0], sizeof(o));
        nullbinder = o.u.binder;
    }
    CHECK(rc == 0 && nullbinder == 0, "checkService missing -> null");

    /* fix86 regression: addService of an OWN binder, then
     * checkService from the same process (AMS platform_compat
     * shape). The supervisor registry must hold a strong+weak
     * ref like the real servicemanager handle does: owner gets
     * BR_INCREFS+BR_ACQUIRE at addService (else a Java Binder
     * whose only ref was a dead local is GC'd, its JavaBinder
     * destroyed, and the BINDER_TYPE_BINDER reply cookie points
     * at a zeroed vtable), checkService returns the local
     * BINDER ptr/cookie verbatim, and tryUnregisterService
     * drops the ref with BR_RELEASE+BR_DECREFS. */
    {
        static char self_obj, self_cookie_obj;
        uint64_t self_ptr = (uint64_t)&self_obj;
        uint64_t self_cookie = (uint64_t)&self_cookie_obj;
        int before[4];
        memcpy(before, g_ref_br_count, sizeof(before));
        memset(&in, 0, sizeof(in));
        p_token(&in, "android.os.IServiceManager");
        p_string16(&in, "test.self");
        p_binder_obj(&in, self_ptr, self_cookie);
        p_i32(&in, 0); /* allowIsolated */
        p_i32(&in, 8); /* dumpPriority DEFAULT */
        rc = transact(0, 3, &in, &reply, 0);
        CHECK(rc == 0 && g_ref_br_count[0] == before[0] + 1 &&
              g_ref_br_count[1] == before[1] + 1 &&
              g_ref_br_ptr == self_ptr &&
              g_ref_br_cookie == self_cookie,
              "addService own binder -> BR_INCREFS+BR_ACQUIRE "
              "(increfs %+d acquire %+d)",
              g_ref_br_count[0] - before[0],
              g_ref_br_count[1] - before[1]);
        memset(&in, 0, sizeof(in));
        p_token(&in, "android.os.IServiceManager");
        p_string16(&in, "test.self");
        rc = transact(0, 2, &in, &reply, 0);
        struct flat_binder_object so = { 0 };
        if (rc == 0 && reply.noffsets >= 1)
            memcpy(&so, reply.data + reply.offsets[0], sizeof(so));
        CHECK(rc == 0 && so.type == BINDER_TYPE_BINDER &&
              so.u.binder == self_ptr && so.cookie == self_cookie,
              "checkService own service -> local BINDER ptr/cookie");
        memcpy(before, g_ref_br_count, sizeof(before));
        memset(&in, 0, sizeof(in));
        p_token(&in, "android.os.IServiceManager");
        p_string16(&in, "test.self");
        p_binder_obj(&in, self_ptr, self_cookie);
        rc = transact(0, 13, &in, &reply, 0);
        /* release cmds may arrive after the reply; drain briefly */
        for (int iter = 0; iter < 20 &&
             (g_ref_br_count[2] == before[2] ||
              g_ref_br_count[3] == before[3]); iter++) {
            unsigned char w[4096];
            memcpy(w, g_pending, g_pending_len);
            size_t wlen = g_pending_len;
            g_pending_len = 0;
            struct pollfd pfd = { .fd = g_fd, .events = POLLIN };
            if (wlen == 0 && poll(&pfd, 1, 200) <= 0) break;
            size_t rused = 0;
            if (write_read(w, wlen, g_rbuf, sizeof(g_rbuf),
                           &rused) < 0)
                break;
            size_t pos = 0;
            while (pos + 4 <= rused) {
                int d = 0;
                struct parcel dummy = { 0 };
                pos += handle_br(g_rbuf + pos, rused - pos, &dummy, &d);
            }
            if (rused == 0) usleep(5000);
        }
        CHECK(rc == 0 && g_ref_br_count[2] == before[2] + 1 &&
              g_ref_br_count[3] == before[3] + 1,
              "tryUnregisterService -> BR_RELEASE+BR_DECREFS "
              "(release %+d decrefs %+d)",
              g_ref_br_count[2] - before[2],
              g_ref_br_count[3] - before[3]);
    }

    /* getService test.echo -> handle */
    memset(&in, 0, sizeof(in));
    p_token(&in, "android.os.IServiceManager");
    p_string16(&in, "test.echo");
    rc = transact(0, 1, &in, &reply, 0);
    uint32_t handle = 0;
    if (rc == 0 && reply.noffsets >= 1) {
        struct flat_binder_object o;
        memcpy(&o, reply.data + reply.offsets[0], sizeof(o));
        if (o.type == BINDER_TYPE_HANDLE) handle = o.u.handle;
    }
    CHECK(rc == 0 && handle != 0, "getService test.echo handle=%u",
          handle);
    if (!handle) return 1;
    /* Servicemanager addService flush shape: BC_ACQUIRE +
     * BC_INCREFS + BC_REQUEST_DEATH_NOTIFICATION == 32 bytes,
     * must be fully consumed (device: consumed 16, abort). */
    {
        unsigned char w[32]; size_t wl = 0;
        uint32_t bc;
        bc = BC_ACQUIRE; memcpy(w + wl, &bc, 4); wl += 4;
        memcpy(w + wl, &handle, 4); wl += 4;
        bc = BC_INCREFS; memcpy(w + wl, &bc, 4); wl += 4;
        memcpy(w + wl, &handle, 4); wl += 4;
        struct binder_handle_cookie hc = { handle, 0x1234 };
        bc = BC_REQUEST_DEATH_NOTIFICATION;
        memcpy(w + wl, &bc, 4); wl += 4;
        memcpy(w + wl, &hc, sizeof(hc)); wl += sizeof(hc);
        size_t rused = 0;
        int wrc = write_read(w, wl, g_rbuf, 0, &rused); /* flush */
        CHECK(wrc == 0 && wl == 32 && g_last_write_consumed == 32,
              "addService flush 32B fully consumed (%ld)",
              g_last_write_consumed);
        size_t pos = 0;
        while (pos + 4 <= rused) {
            int d = 0; struct parcel dummy = { 0 };
            pos += handle_br(g_rbuf + pos, rused - pos, &dummy, &d);
        }
        /* clear it again (also exercises BC_CLEAR encoding) */
        unsigned char cw[16]; size_t cl = 0;
        bc = BC_CLEAR_DEATH_NOTIFICATION;
        memcpy(cw + cl, &bc, 4); cl += 4;
        memcpy(cw + cl, &hc, sizeof(hc)); cl += sizeof(hc);
        rused = 0;
        wrc = write_read(cw, cl, g_rbuf, 0, &rused); /* flush */
        CHECK(wrc == 0 && g_last_write_consumed == 16,
              "clear death notification consumed (%ld)",
              g_last_write_consumed);
        pos = 0;
        while (pos + 4 <= rused) {
            int d = 0; struct parcel dummy = { 0 };
            pos += handle_br(g_rbuf + pos, rused - pos, &dummy, &d);
        }
    }

    /* echo transaction with fd passing */
    int pipefd[2];
    if (pipe(pipefd) < 0) return 1;
    if (write(pipefd[1], "ping", 4) < 0) return 1;
    close(pipefd[1]);
    memset(&in, 0, sizeof(in));
    p_token(&in, "test.IEcho");
    p_string16(&in, "hello");
    p_fd_obj(&in, pipefd[0]);
    rc = transact(handle, 1, &in, &reply, 0);
    char msg[256] = "", fdbuf[64] = "";
    if (rc == 0) {
        struct reader rd = { reply.data, reply.size, 0 };
        r_i32(&rd);
        r_string16(&rd, msg, sizeof(msg));
        if (reply.noffsets >= 1) {
            struct binder_fd_object fo;
            memcpy(&fo, reply.data + reply.offsets[0], sizeof(fo));
            ssize_t n = read(fo.fd, fdbuf, sizeof(fdbuf) - 1);
            if (n > 0) fdbuf[n] = 0;
            close(fo.fd);
        }
    }
    CHECK(rc == 0 && strcmp(msg, "echo:hello:ping") == 0,
          "echo txn reply: %s", msg);
    CHECK(strcmp(fdbuf, "pong") == 0, "fd passed back content: %s",
          fdbuf);
    close(pipefd[0]);

    /* death notification */
    struct binder_handle_cookie pc = { handle, 0xdeadbeef };
    queue_cmd(BC_REQUEST_DEATH_NOTIFICATION, &pc, sizeof(pc));
    memset(&in, 0, sizeof(in));
    p_token(&in, "test.IEcho");
    rc = transact(handle, 99, &in, &reply, 1); /* oneway: server exits */
    CHECK(rc == 0, "oneway die txn rc=%d", rc);
    int status;
    waitpid(server, &status, 0);
    printf("ok: server exited status=%d\n", WEXITSTATUS(status));
    /* read until BR_DEAD_BINDER (may already be queued) */
    for (int iter = 0; iter < 50 && !g_dead_cookie_seen; iter++) {
        unsigned char w[4096];
        memcpy(w, g_pending, g_pending_len);
        size_t wlen = g_pending_len;
        g_pending_len = 0;
        size_t rused = 0;
        if (write_read(w, wlen, g_rbuf, sizeof(g_rbuf), &rused) < 0)
            break;
        size_t pos = 0;
        while (pos + 4 <= rused) {
            int done = 0;
            struct parcel dummy = { 0 };
            pos += handle_br(g_rbuf + pos, rused - pos, &dummy, &done);
        }
    }
    CHECK(g_dead_cookie_seen == 0xdeadbeef,
          "death notification cookie=%#lx",
          (unsigned long)g_dead_cookie_seen);

    /* transact to dead handle -> BR_DEAD_REPLY */
    memset(&in, 0, sizeof(in));
    p_token(&in, "test.IEcho");
    p_string16(&in, "again");
    rc = transact(handle, 1, &in, &reply, 0);
    CHECK(rc == 2, "txn to dead service rc=%d (want dead reply)", rc);
    /* context manager claim + routed listServices */
    int ctx_ready[2];
    if (pipe(ctx_ready) < 0) return 1;
    pid_t claimer = fork();
    if (claimer == 0) {
        close(ctx_ready[0]);
        ctx_claimer_main(ctx_ready[1]);
        _exit(0);
    }
    close(ctx_ready[1]);
    char cch;
    CHECK(read(ctx_ready[0], &cch, 1) == 1,
          "context manager claimer ready");
    memset(&in, 0, sizeof(in));
    p_token(&in, "android.os.IServiceManager");
    p_i32(&in, 15);
    rc = transact(0, 4, &in, &reply, 0);
    count = -1;
    found = 0;
    printf("ctx reply rc=%d size=%zu ints=%d %d %d %d\n", rc,
           reply.size,
           reply.size >= 4 ? *(int32_t *)reply.data : -99,
           reply.size >= 8 ? *(int32_t *)(reply.data + 4) : -99,
           reply.size >= 12 ? *(int32_t *)(reply.data + 8) : -99,
           reply.size >= 16 ? *(int32_t *)(reply.data + 12) : -99);
    if (rc == 0) {
        struct reader rd = { reply.data, reply.size, 0 };
        r_i32(&rd);
        count = r_i32(&rd);
        for (int i = 0; i < count; i++) {
            char name[160];
            r_string16(&rd, name, sizeof(name));
            printf("  ctx service: %s\n", name);
            if (strcmp(name, "manager") == 0) found = 1;
        }
    }
    CHECK(rc == 0 && found,
          "listServices via real context manager count=%d", count);
    kill(claimer, SIGTERM);
    waitpid(claimer, &status, 0);
    printf("ok: claimer exited status=%d\n", WEXITSTATUS(status));
    /* registry resumes after claimer death */
    memset(&in, 0, sizeof(in));
    p_token(&in, "android.os.IServiceManager");
    p_i32(&in, 15);
    rc = transact(0, 4, &in, &reply, 0);
    count = -1;
    int sf_found = 0, producer_found = 0;
    if (rc == 0) {
        struct reader rd = { reply.data, reply.size, 0 };
        r_i32(&rd);
        count = r_i32(&rd);
        for (int i = 0; i < count; i++) {
            char name[160];
            r_string16(&rd, name, sizeof(name));
            printf("  service: %s\n", name);
            if (strcmp(name, "SurfaceFlinger") == 0) sf_found = 1;
            if (strcmp(name, "skernel.producer") == 0) producer_found = 1;
        }
    }
    /* Supervisor pre-registers virtual SurfaceFlinger(+AIDL),
     * skernel.producer, media.audio_policy and (fix84)
     * apexservice: resumed registry lists exactly those five. */
    CHECK(rc == 0 && count == 5 && sf_found && producer_found,
          "registry resumes after claimer death count=%d sf=%d "
          "producer=%d", count, sf_found, producer_found);
    /* property_service v2 setprop (supervisor fake init socket);
     * two sequential connections, like binder_test then the
     * external setprop binary on device */
    for (int attempt = 0; attempt < 2; attempt++) {
        int ps = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_un un = { .sun_family = AF_UNIX };
        strcpy(un.sun_path, "/dev/socket/property_service");
        int prc = ps >= 0 ? connect(ps, (struct sockaddr *)&un,
                                    sizeof(un)) : -1;
        int32_t result = -99;
        if (prc == 0) {
            uint32_t cmd = 0x00020001U; /* PROP_MSG_SETPROP2 */
            const char *nm = "skernel.test";
            const char *vl = attempt ? "hello-device" : "hello-vm";
            /* Real bionic wire format (SocketWriter::WriteString):
             * {cmd, name_len, name, value_len, value}, lens exclude
             * NUL, sent as writev of 5 iovecs. An earlier version
             * of this test invented {cmd,nl,vl,name,value} matching
             * an equally wrong supervisor parser, so both passed
             * while real setprop hung waiting for the ack. */
            uint32_t nl = strlen(nm), vl2 = strlen(vl);
            struct iovec iov[5] = {
                { &cmd, 4 }, { &nl, 4 }, { (void *)nm, nl },
                { &vl2, 4 }, { (void *)vl, vl2 },
            };
            if (writev(ps, iov, 5) ==
                (ssize_t)(12 + nl + vl2))
                if (recv(ps, &result, 4, MSG_WAITALL) != 4)
                    result = -98;
        }
        CHECK(prc == 0 && result == 0,
              "property_service setprop skernel.test result=%d", result);
        if (ps >= 0) close(ps);
    }
    /* logdw datagram (supervisor surfaces guest log) */
    {
        int ls = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        struct sockaddr_un un = { .sun_family = AF_UNIX };
        strcpy(un.sun_path, "/dev/socket/logdw");
        unsigned char pkt[256] = { 0 };
        uint16_t hdr = 28;
        memcpy(pkt + 2, &hdr, 2);
        int32_t mypid = getpid();
        memcpy(pkt + 4, &mypid, 4);
        memcpy(pkt + 8, &mypid, 4);
        unsigned char *pl = pkt + hdr;
        pl[0] = 6; /* ERROR */
        strcpy((char *)pl + 1, "binder_test");
        strcpy((char *)pl + 1 + 12, "guestlog-probe");
        size_t plen = 1 + 12 + 15;
        uint16_t total = hdr + plen;
        memcpy(pkt, &total, 2);
        /* liblog connects the datagram socket, then writev;
         * connect path is rewritten into rootfs by supervisor */
        ssize_t sent = -1;
        if (ls >= 0 && connect(ls, (struct sockaddr *)&un,
                               sizeof(un)) == 0)
            sent = send(ls, pkt, total, 0);
        CHECK(sent == total, "logdw datagram sent=%zd", sent);
        if (ls >= 0) close(ls);
    }
    CHECK(munmap(g_binder_map, 128 * 1024) == 0,
          "munmap binder slot ok");

    printf(g_failures ? "BINDER_TEST FAILED (%d)\n"
                      : "BINDER_TEST PASSED\n", g_failures);
    return g_failures ? 1 : 0;
}
