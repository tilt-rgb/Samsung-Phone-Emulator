# skernel P3 — userspace binder shim

Status 2026-12-18: P1 and P2 succeeded on device (stock Edge 70,
Android 16, no root). P2: guest sh spawns children, identity lies,
fake Samsung prop_area (693 props, `getprop` SM-S911B on device),
~5,200 trapped syscalls, exit 0. Known leak then: SELinux context
`u:r:shell:s0` via `/proc/thread-self/attr/current`. P3 closes that
and implements the binder kernel interface in the supervisor.

Goal remains One UI Home on screen (P5), no root. Guest: SM-S911B
(dm1q) Android 14 / One UI 6.1.1 userspace. Host: Edge 70 stock.

On-device P3 test (2026-12-18) found two bugs, both fixed:
1. `binder_test: File exists`, exit 126. binder_test is a static
   ET_EXEC at 0x400000 -- and so was skernel itself (aarch64 build
   was plain `-static`), inherited by every guest process via fork.
   `MAP_FIXED_NOREPLACE` at 0x400000 collided with skernel's own
   image. Fix: skernel aarch64 builds `-static-pie` (randomized high
   VA, 0x400000 free), and the loader now tracks the previous guest
   prog/interp VA ranges and unmaps them on ET_EXEC collision
   (execve replaces the address space; argv/envp are copied out of
   the old image first). Static->static exec validated in VM.
2. `service list` hung in a futex/getuid/writev loop.
   libbinder's defaultServiceManager() blocks in
   WaitForProperty("servicemanager.ready","true") logging "Waited
   for servicemanager.ready for a second..." via liblog -- and
   connect("/dev/socket/logdw") was reaching the HOST logd, since
   unix socket paths were not translated. Fix: supervisor
   synthesizes servicemanager.ready/hwservicemanager.ready=true
   (its registry answers from the start), connect/bind of absolute
   unix paths are performed by the supervisor on a pidfd_getfd dup
   with the path rewritten into the rootfs, /dev/socket/logdw is a
   supervisor datagram sink (accept-and-discard; no guest logd yet),
   and repeated identical syscall log lines are suppressed with a
   count so guest loops cannot explode the log. binder: log lines
   are never suppressed.

Retest on device: BINDER_TEST PASSED (register/echo/fd passing/
oneway/death/DEAD_REPLY), SELinux lie `u:r:su:s0` ok, supervisor
registry `service list` -> Found 0. Remaining failure: real guest
servicemanager exec ENOENT -- its PT_INTERP is
/system/bin/bootstrap/linker64 (also hwservicemanager, init;
surfaceflinger/app_process64 use /system/bin/linker64), missing from
the bundle. Fix: bundle now carries system/bin/bootstrap/linker64 +
system/lib64/bootstrap/{libc,libdl,libdl_android,libm}.so (bootstrap
libc is byte-identical to the system copy already bundled), and the
loader falls back to /system/bin/linker64 with a stderr warning when
a named PT_INTERP is missing from the rootfs (bootstrap and APEX
linkers are the same bionic linker). Both paths validated in VM
(qemu --no-seccomp: servicemanager starts, fails only opening
/dev/binder, as expected without the shim).

## Core idea: deferred seccomp notifications are blocking ioctls

Every guest syscall already traps to the single-threaded supervisor
via seccomp-notify. A guest binder thread blocked in
`ioctl(BINDER_WRITE_READ)` waiting for work is, from the shim's
point of view, just a notification we have not answered yet. The
supervisor stores the pending request (tid, read buffer, write_read
struct address) and keeps serving every other tracee. When a
transaction, reply, death event or refcount command arrives for
that process, the supervisor writes the `BR_*` commands into the
guest read buffer, updates `read_consumed`, and answers the ioctl.
No supervisor threads, no serialization deadlock: nested
transactions work because a thread waiting for a reply can instead
be woken with a `BR_TRANSACTION` (kernel transaction-stack
behavior), and its eventual reply is queued per-thread
(`to_tid`) until it reads again.

## Fake device

- `open("/dev/binder"|"/dev/hwbinder"|"/dev/vndbinder")` returns an
  eventfd installed via ADDFD, recorded per-process with its domain
  (0/1/2). The supervisor signals it when work queues for that
  endpoint and drains it when the queue empties, so `poll`/`epoll`
  block when idle and wake on transactions. (First version used a
  memfd for mmap; on device servicemanager's Looper spun ~114k
  `sched_yield` because epoll on a regular file is always ready,
  and it never claimed the context manager — see below.)
  libbinder's `mmap` of the driver fd (PROT_READ,
  MAP_PRIVATE|MAP_NORESERVE, ~1 MiB, never dereferenced) is
  intercepted and answered with a per-domain VA slot beside the
  parcel arena; `munmap`/`mprotect`/`madvise` on the slot are faked.
  `fcntl(F_GETFL/F_SETFL)` on the fd is intercepted so O_NONBLOCK
  state is the shim's, not the eventfd's.
- `BINDER_SET_CONTEXT_MGR_EXT` ioctl size must be
  `sizeof(flat_binder_object)` = 24; it was defined as 16, so the
  number never matched libbinder's, the claim fell into "unknown
  ioctl", and the real servicemanager never became context manager
  on device (registry kept answering `Found 0`). Fixed; claim
  routing VM-validated with a raw-protocol claimer.
- `stat`/`fstat` lie: character device 0666, rdev 10:235.
- `read`/`write` on the fd: `-EINVAL`, like the kernel.
- `close` marks the endpoint dead (nodes die, death notifications
  fire), then CONTINUEs so the kernel really closes the eventfd.
  `dup`/`dup3`/`fcntl(F_DUPFD*)` of binder (and SELinux query) fds
  are intercepted and re-installed via ADDFD so the supervisor's
  fd-kind map stays correct. Fork inherits the fd map from the
  parent tracee (endpoint shared, like the kernel's binder_proc
  behind an inherited fd).
- Process death is detected three ways: supervisor reaping
  (subreaper), binder fd close, and a liveness poll of known binder
  processes each supervisor loop (a daemon reaped by its guest
  parent is invisible to the supervisor's waitpid; zombie state in
  `/proc/<pid>/stat` counts as dead).

## Protocol implemented

Ioctls: `BINDER_WRITE_READ`, `BINDER_VERSION` (8),
`BINDER_SET_MAX_THREADS`, `BINDER_SET_CONTEXT_MGR[_EXT]` (parses
the `FLAT_BINDER_FLAG_TXN_SECURITY_CTX` flag),
`BINDER_THREAD_EXIT`, `BINDER_SET_IDLE_TIMEOUT/PRIORITY`,
`BINDER_ENABLE_ONEWAY_SPAM_DETECTION` (accepted, ignored). Others
(`GET_NODE_INFO_FOR_REF`, freeze, ...) return `-EINVAL`; libbinder
treats those failures gracefully (e.g. strong-ref count -1 means
"has clients" to servicemanager).

Write commands: `BC_TRANSACTION[_SG]`, `BC_REPLY[_SG]`,
`BC_FREE_BUFFER`, `BC_INCREFS/ACQUIRE/RELEASE/DECREFS`,
`BC_INCREFS_DONE/ACQUIRE_DONE`, `BC_ATTEMPT_ACQUIRE`,
`BC_REGISTER_LOOPER/ENTER_LOOPER/EXIT_LOOPER`,
`BC_REQUEST_DEATH_NOTIFICATION`, `BC_CLEAR_DEATH_NOTIFICATION`,
`BC_DEAD_BINDER_DONE`, `BC_ACQUIRE_RESULT`.

Read commands generated: `BR_TRANSACTION`,
`BR_TRANSACTION_SEC_CTX` (when the target requested a security
context; context string `u:r:su:s0` appended in the arena),
`BR_REPLY`, `BR_TRANSACTION_COMPLETE`, `BR_DEAD_REPLY`,
`BR_FAILED_REPLY`, `BR_INCREFS/ACQUIRE/RELEASE/DECREFS`,
`BR_ACQUIRE_RESULT`, `BR_DEAD_BINDER`,
`BR_CLEAR_DEATH_NOTIFICATION_DONE`, `BR_SPAWN_LOOPER` (queued
transaction, no idle thread, max_threads not reached: prepended to
the next read of that process).

## Transactions, parcels, fds

Parcels are opaque: supervisor copies data + offsets from the
sender, routes, and only rewrites the objects the offsets point
at, exactly like the kernel:

- `BINDER_TYPE_BINDER/WEAK_BINDER` (ptr+cookie) becomes a
  per-receiver handle (`BINDER_TYPE_HANDLE/WEAK_HANDLE`); node
  identity is (owner tgid, domain, ptr). Sending a handle back to
  its owner converts it to the local binder object again.
- `BINDER_TYPE_FD`: the fd is pulled out of the sender with
  `pidfd_getfd` at delivery time and installed into the receiver
  with `SECCOMP_IOCTL_NOTIF_ADDFD` on its pending notification,
  then the parcel fd number is rewritten.
- `BINDER_TYPE_FDA` (HIDL fd arrays) is not translated yet;
  logged. `BINDER_TYPE_PTR` passes through.
- Sender identity in `binder_transaction_data`: real guest tgid
  (P2 keeps real PIDs), fake uid from `--uid`.
- Refcounts: per-process handle strong/weak counts; first handle
  creation queues `BR_INCREFS`+`BR_ACQUIRE` to the owner, totals
  dropping to zero queue `BR_RELEASE`/`BR_DECREFS`.
- Death: `BC_REQUEST_DEATH_NOTIFICATION` registers (node, cookie);
  owner death queues `BR_DEAD_BINDER` to registrants, sync senders
  with in-flight transactions to the dead process get
  `BR_DEAD_REPLY`, later transactions to its handles get
  `BR_DEAD_REPLY`, unknown handles `BR_FAILED_REPLY`.
- Oneway: `BR_TRANSACTION_COMPLETE`, no reply tracking.

Delivered parcel bytes live in a per-process arena: 4 MiB
pre-mapped at a fixed VA (`0x6000000000`, fallbacks) before fork,
COW in every guest process. The supervisor writes parcel + offsets
there with `process_vm_writev` and sets `data.ptr.buffer/offsets`
to arena addresses, so `BR_TRANSACTION` looks exactly like the
kernel's mmap-buffer delivery. `BC_FREE_BUFFER` releases the slot.
Arena exhaustion drops the transaction (logged); 4 MiB is several
max-size (1 MiB) transactions in flight.

## Service manager: both, in order

Handle 0 has two possible owners:

1. **Supervisor registry** (default, binder domain only): the
   supervisor itself answers `android.os.IServiceManager`
   transactions. Android 14 codes: getService=1, checkService=2,
   addService=3, listServices=4, registerForNotifications=5,
   unregisterForNotifications=6, isDeclared=7,
   getDeclaredInstances=8, updatableViaApex=9, getUpdatableNames=10,
   getConnectionInfo=11, registerClientCallback=12,
   tryUnregisterService=13, getServiceDebugInfo=14; plus
   PING/INTERFACE transactions. Parcel details that matter:
   interface token is i32 strictmode|0x80000000, i32 work-source,
   i32 'SYST', String16 descriptor; replies start with i32
   exception; `writeStrongBinder` is a 24-byte flat object plus a
   trailing stability i32 (12 = SYSTEM, 0 only for null — readers
   reject UNDECLARED non-null). `IServiceCallback.onRegistration`
   (code 1, oneway) fires on registration, including immediately
   if the service already exists. Supervisor-generated parcels are
   marked pre-transformed so object translation does not rewrite
   handles that are already in receiver terms.
2. **Real guest servicemanager**: `BINDER_SET_CONTEXT_MGR[_EXT]`
   claims handle 0 for that domain; transactions route to it with
   `target.ptr = 0` (libbinder dispatches to the context object),
   with `BR_TRANSACTION_SEC_CTX` if it asked. If it dies, the
   supervisor registry resumes. This is the path for the real
   `servicemanager` and later `hwservicemanager` (hwbinder domain
   has no supervisor registry; unclaimed handle 0 there returns
   `BR_DEAD_REPLY`).

Why both: the registry proves the protocol and unblocks clients
immediately; the real servicemanager additionally needs SELinux
answers (below) and service_contexts entries for every name, so it
is a stretch goal on top of a working shim, not a prerequisite.

## SELinux lies (closing the P2 leak)

- `/proc/{self,thread-self,<pid>}/attr/*` reads return
  `u:r:su:s0` (was host `u:r:shell:s0`).
- `/sys/fs/selinux/enforce` = `1`, `status` = binary
  selinux_kernel_status (enforcing), `policyvers`/`mls`/
  `deny_unknown` etc. canned, `class/<class>/index` and
  `class/<class>/perms/<perm>` = `1` (libselinux class/perm
  discovery before `selinux_check_access`).
- `/sys/fs/selinux/access` and `context` are write-then-read query
  fds intercepted in the supervisor: access always grants
  (`ffffffff ffffffff 0 0 1 0`), context echoes the query.
- Bundle includes the guest `*_service_contexts` files, because
  real servicemanager rejects names with no contexts entry before
  ever calling check_access.

Per-service SELinux domains are a later consistency project; every
guest process claims `u:r:su:s0` for now.

## Validation in the VM

`skernel/binder_test.c` is an original raw-protocol test (no
libbinder): forks a server, registers `test.echo` with the
supervisor registry, then the client checks ping/interface
descriptor, listServices, checkService-null, getService handle,
sync echo transaction with fd passing in both directions (pipe
contents verified), oneway, death notification cookie after server
exit, and `BR_DEAD_REPLY` to the dead handle. Static x86_64 build
under the full loader+supervisor: **BINDER_TEST PASSED**, exit 0.
That run also caught and fixed: ET_EXEC `AT_PHDR` (static binaries
crashed), supervisor-parcel double translation, and death
detection for guest-reaped daemons. P2 shell regression re-checked
(child exec still works). aarch64 static cross-build produced;
guest `service`/`servicemanager` themselves only validate on
device (seccomp cannot run under qemu-user).

## Bundle and on-device test

`p3-adb/`: `skernel` (aarch64 static, 835K) +
`rootfs-p3.tar.gz` (5.5M, contains `rootfs/` prefix — extract
without `-C rootfs`). Rootfs = P2 rootfs + guest `service`,
`servicemanager`, libbinder/libvintf/libutils/libvndksupport/
libtinyxml2/libdl_android closure, `*_service_contexts`, the
aarch64 `binder_test`, and `/system/bin/p3-test` which runs:
binder_test, `service list` (supervisor registry), starts real
servicemanager, `service list` + `service check manager` through
it, kills it, `service list` again (registry resumes).

## Known limits / next (P4)

- `poll`/`epoll` readiness is per-endpoint, not per-thread: a
  reply queued for one thread makes the fd readable for all
  pollers of the process (kernel is similar; looper threads then
  race into WRITE_READ and all but one block/EAGAIN there).
- One binder endpoint per (process, domain): multiple opens of
  `/dev/binder` in one process merge into one binder_proc.
  Closing one fd kills the endpoint even if another remains open.
- `BINDER_TYPE_FDA` not translated (HIDL); hwservicemanager
  registry semantics are the guest binary's problem once it runs.
- No priority inheritance / scheduling, no transaction freezing,
  no oneway spam detection, no `BR_FROZEN_REPLY`.
- App-domain SELinux (APK) still untested; adb shell domain only.
- P4 is the graphics path (SurfaceFlinger/HWC onto host Surface).

## On-device iterations (2026-12-18, Edge 70)

Raw binder protocol passed on device (`BINDER_TEST PASSED`, registry
`service list` Found 0). Real guest servicemanager then exposed, in
order: static ET_EXEC load collision (skernel now `-static-pie`),
libbinder waiting on `servicemanager.ready` while logging to host
logd (props synthesized, unix sockets rewritten into rootfs, logdw
sink), missing bootstrap linker in bundle (added + loader interp
fallback), `SET_CONTEXT_MGR_EXT` ioctl size 16 vs 24 (claim never
matched), memfd binder fd always poll-ready (now supervisor-signaled
eventfd, mmap intercepted to VA slot), and `BINDER_SET_MAX_THREADS`
size 8 vs kernel UAPI `__u32` size 4 (`0x40046205`, every libbinder
process got -EINVAL; fixed, all binder ioctls audited vs UAPI incl.
FREEZE/GET_NODE_DEBUG_INFO/GET_NODE_INFO_FOR_REF/GET_EXTENDED_ERROR/
ENABLE_ONEWAY_SPAM_DETECTION).

Servicemanager still spun (~117k notifies in 2s) without a logged
claim after those fixes, so diagnostics were added to make the next
run self-explaining: spin detector (per-pid top syscall + args every
10k notifies, stderr + log), guest logd packets parsed and surfaced
(`guestlog E/<tag> (pid): msg`, WARN+ also to stderr), every binder
ioctl logged with pid (WRITE_READ rate-limited per proc), claim
attempts logged, unknown ioctls logged with pid. Also implemented:
fake `property_service` socket (v1/v2 setprop, updates prop_area in
place + futex wake; pre-seeded runtime props incl. `init.svc.*`,
`sys.boot_completed`; unknown names acked only), close of one binder
fd dup no longer kills the endpoint/claim while another remains,
and routing checks target liveness first (claimer killed+reaped by
guest parent no longer hangs clients; registry resumes).

`binder_test` now also covers a servicemanager-shaped claimer
(main thread epoll Looper + flush-only WRITE_READ, threadpool
thread answering listServices via handle 0 with secctx delivery,
registry resume after claimer death), property_service setprop, and
logdw datagram. VM: BINDER_TEST PASSED repeatedly (10/10).

On-device that bundle FAILED 3 while VM passed: ctx threadpool
WRITE_READ got ENOTTY, property_service/logdw connect ENOENT,
servicemanager sched_yield spin. Root causes found in code:
(1) a new THREAD tracee inherited the fd map of its process's
parent (ppid), whose stale fd records (kind NORMAL) shadowed the
process's binder fd record in sibling search, so threadpool
ioctls were CONTINUE'd onto the eventfd -> ENOTTY. Threads share
the process fd table; inheritance is now only for new processes
(tid == tgid), and fd-kind lookup prefers special kinds over
NORMAL. VM fd numbering hid it. (2) Guest unix sockets were
filesystem sockets under the rootfs; on device connect got ENOENT
(shell-domain sock_file creation in /data/local/tmp is
SELinux-restricted, bind failed silently). Guest sockets now live
in the abstract namespace as
"\0skernel-<supervisor-pid>-<guest-abs-path>", listeners log
startup success/failure loudly. proc_tgid failures are also
logged instead of silently treating threads as processes.

Next on-device run: BINDER_TEST PASSED fully (ctx claimer
threadpool, registry resume, setprop, guestlog), but the external
guest `setprop` binary then hung in `recvfrom(MSG_WAITALL)`
waiting for the property_service ack. Root cause: the v2 wire
format was wrong on BOTH sides of our own test. Real bionic
(`SocketWriter::WriteString`, verified by disassembling guest
libc, writev of 5 iovecs on device) sends
`{cmd, name_len, name, value_len, value}` with lens excluding the
NUL; the supervisor parser and the raw test client both used
invented `{cmd, name_len, value_len, name, value}` with NUL-
inclusive lens, so they agreed with each other while the parser
read the first 4 name bytes ("skin") as a huge value_len and
waited forever for bytes that never come. Parser and test client
now use the real format (test does two sequential connections,
writev + MSG_WAITALL like bionic); every property_service
accept/msg/ack is logged. p3-test steps are timeout-wrapped
(toybox `timeout` symlink added to bundle) so one hang cannot
block the servicemanager part.

Next on-device run: BINDER_TEST PASSED, external setprop/getprop
ok, registry Found 0 -- but every real libbinder client logged
"*** BAD COMMAND -2147454458 received from Binder driver" twice
(-2147454458 = BR_TRANSACTION_COMPLETE) and the real
servicemanager still spun in sched_yield x10000/window, never
claiming. Two separate root causes:

1. Servicemanager spin: the canned /sys/fs/selinux/status had
   sequence=1. Odd sequence means "kernel is updating status";
   libselinux selinux_status_updated() spins in sched_yield
   until it turns even. servicemanager imports it, so its main
   thread burned yields before ever claiming. Sequence is now 2.

2. BAD COMMAND: WRITE_READ with read_size=0 is libbinder's
   flush path (talkWithDriver(false), read_buffer=0). The
   supervisor generated BR_TRANSACTION_COMPLETE from the write
   side, reported read_consumed>0 and wrote to read_buffer=0.
   libbinder then set mIn size over its stale buffer and later
   parsed an old TRANSACTION_COMPLETE in executeCommand context
   (which does not handle it) -> BAD COMMAND. Kernel semantics:
   nothing is consumed on a flush; generated BRs stay in the
   todo queue. Now read_size=0 queues generated BRs and reports
   read_consumed=0; pending cmds/txns also ride the same read
   after write-generated BRs (COMPLETE then REPLY, kernel todo
   order) instead of only when the write generated nothing.
   Every delivered BR stream is logged (cmd names + bytes).

binder_test now validates every BR stream strictly (known cmds,
exact sizes, ends exactly at read_consumed, COMPLETE before
REPLY) and has a flush test: oneway ping with read_size=0 must
report read_consumed=0 and deliver COMPLETE on the next read.
VM: BINDER_TEST PASSED with strict validation. Expected on
device: no BAD COMMAND, servicemanager claims, Found 1 services.

On-device retest after that: spin gone, real servicemanager
claimed the context manager and set servicemanager.ready=true,
but clients still got one BAD COMMAND per registry list and
Found 0, and transactions routed to the real servicemanager
never got replies. The binder: log showed the threadpool's
first write as "unknown BC 0x630c". Root cause, checked against
the kernel UAPI header (linux/android/binder.h): payload-less
BC/BR commands are _IO (direction 0), not _IOW/_IOR. We had the
direction bits set on both sides, so binder_test passed while
libbinder never matched BR_TRANSACTION_COMPLETE (ours
0x80007206, real 0x7206) -- every transact aborted as BAD
COMMAND -- and BC_ENTER_LOOPER (real 0x630c) was unknown, so
the write parser stopped before the BC_REPLY queued after it
and the servicemanager threadpool never replied. Also
BR_TRANSACTION_SEC_CTX shares nr 2 with BR_TRANSACTION (larger
size); ours was nr 20. All BC/BR encodings now match UAPI and
binder_test asserts the exact _IO values.

Same round, thread affinity: queued BRs are now pinned to the
sending tid where the kernel keeps them on the thread todo list
(TRANSACTION_COMPLETE/DEAD_REPLY and flush/overflow-generated
BRs, split into whole commands); replies only to their sender
tid without head-of-line blocking other txns; incoming txns
prefer a looper thread; SPAWN_LOOPER only to a non-looper
thread. A sync txn sent via flush now wakes waiters after
queueing (registry REPLY was already queued; delivery is via
ride-along on the sender's next read, COMPLETE+REPLY together).
Context-manager self-transactions route to itself instead of
the supervisor registry, and handle-0 routing is logged.
O_NONBLOCK is per-fd, not per-process. Guestlog parsing tries
both log_msg (28B) and legacy logger_entry (20B) header shapes.
binder_test gained flush-sync and multithread looper-affinity
tests. VM: BINDER_TEST PASSED. Expected on device: no BAD
COMMAND, registry list Found 0 cleanly, then Found 1 services
with manager: [android.os.IServiceManager] from the real
servicemanager, Service manager: found, registry resumes.

On-device after that (58f883a): BAD COMMAND gone everywhere,
servicemanager claimed handle 0 and answered ping/checkService,
but listServices still returned Found 0 and checkService
"manager" returned a binder object with offsets_size=0 (null to
libbinder). Root cause: SET_CONTEXT_MGR_EXT's flat object
ptr/cookie were discarded and handle-0 transactions were
delivered with target.ptr/cookie = 0/0. libbinder
executeCommand uses cookie as the BBinder*; with 0 it skips
onTransact (ping still gets an empty reply), so
addService("manager") and listServices never ran in the real
servicemanager. Fix: store ctx-mgr ptr/cookie at claim (plain
SET_CONTEXT_MGR arg is the ptr) and deliver them as
target.ptr/cookie. binder_test's claimer now asserts the
delivered target ptr/cookie and prints the secctx string.

Same round, per-exe SELinux context lies (P5 direction):
/proc/{self,thread-self,<pid>}/attr/* answers by exe basename
(servicemanager -> u:r:servicemanager:s0, hwservicemanager,
surfaceflinger, init, zygote via app_process64, ...; default
u:r:su:s0), and binder secctx delivery carries the sender's
context instead of a constant. /sys/fs/selinux/access still
grants everything; plat_service_contexts has
manager -> u:object_r:service_manager_service:s0.
binder_test gained a "register" mode (addService "power" --
has a service_contexts entry -- from a child, list/check
power+manager from the parent) run by p3-test while the real
servicemanager is up, separating registration from visibility.
VM: BINDER_TEST PASSED (ctx target.ptr nonzero, secctx
u:r:su:s0 for binder_test), register mode against the
supervisor registry lists power. Expected on device:
Found 1+ services including manager, Service manager: found,
register lists manager+power with checkService offsets=1.

Device retest (6e550a6): onTransact now executes in the real
servicemanager, but listServices replied "SELinux denied."
(ints=-1 15) and checkService power/manager returned an
exception parcel (offsets=0). Root cause was not the access
response format ("ffffffff ffffffff 0 0 1 0" is correct
allowed/decided/auditallow/auditdeny/seqno/flags hex): every
fake file under /sys/fs/selinux/ was tagged FDK_SELINUX_CONTEXT,
so reads of enforce, status and class/<cls>/index +
class/<cls>/perms/<perm> were intercepted and answered from the
empty query-response buffer -> EOF. libselinux
string_to_security_class/av_perm discovery therefore failed and
selinux_check_access denied everything before ever writing to
access. Fix: only the write-then-read query files
(access/context/create/relabel/user) get special fds; all other
selinux fake files are plain memfds with readable content.
Logging: selinux fake-file opens (kind+len), access query +
response, access/context reads. binder_test gained a
selinux_check_access protocol probe (enforce, service_manager
class index, add/find/list perm indices, access write/read
asserting the allowed bit). VM: probe class=1 add/find/list=1,
allowed=decided=ffffffff, BINDER_TEST PASSED. Expected on
device: Found 1+ services including manager, register lists
manager+power, checkService offsets=1, no "SELinux denied."
