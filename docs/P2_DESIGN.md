# skernel P2 — path and identity lies, execve, process model

Status 2026-12-18: P1 succeeded on device (stock Edge 70, Android 16):
guest toybox and sh ran, exit 0, ~600+ trapped syscalls, guest linker
loaded libraries from the rootfs via supervisor path rewriting, mmap
PROT_EXEC from the shell domain worked. P2 builds on that.

Goal remains One UI Home on screen (P5), no root. Guest: SM-S911B
(dm1q) Android 14 / One UI 6.1.1 userspace. Host: Edge 70 stock.

## execve: SIGSYS re-entry (the critical piece)

The seccomp filter returns `SECCOMP_RET_TRAP` for `execve`/`execveat`
only; everything else still goes to the supervisor via
`SECCOMP_RET_USER_NOTIF`. RET_TRAP delivers SIGSYS to a handler we
installed in the guest process before jumping to the guest linker.
The handler re-runs our ELF loader in-process and jumps to the new
image:

- Same PID, so the guest parent's `wait4()` sees the real child and
  its real exit code. `sh -c '/system/bin/toybox echo x; echo $?'`
  behaves correctly, including nested shells and pipelines.
- Handler runs on a dedicated 256 KB sigaltstack (guest
  `sigaltstack()` calls are faked by the supervisor so it stays
  ours; guest `rt_sigaction(SIGSYS)` is also faked).
- Handler code is raw-syscall only: by the time it runs, TLS belongs
  to guest bionic, so no libc/errno/malloc/stdio. The loader was
  rewritten accordingly (anonymous mmap + copy + mprotect, no
  malloc). Built with `-fno-stack-protector` (canary lives in TLS).
- The handler's own openat/readlinkat syscalls carry a magic dirfd
  (`-0x534b`); the supervisor performs them on the host path as-is
  instead of rewriting into the rootfs a second time.
- `#!` scripts are parsed and re-exec'd through their interpreter.
- Exec semantics approximated: CLOEXEC fds closed (enumerated via
  `/proc/self/fd`), caught signals reset to SIG_DFL (ignored stay
  ignored, our SIGSYS stays), signal mask preserved except SIGSYS
  unblocked before the jump, argv/envp copied to a fresh 8 MB stack,
  auxv rebuilt with fake uid/gid and AT_EXECFN = guest path.
- Failure (ENOENT, ENOEXEC, ...) returns -errno in the syscall
  return register and the old image continues, like real execve.

Limitations, documented rather than hidden:

- Old mappings leak on every exec (no munmap of the previous image
  yet). A long shell session exec'ing thousands of commands will
  grow; acceptable for P2, fix by tracking mapping ranges later.
- Exec from a multithreaded guest: other threads keep running old
  code. Shell fork+exec (single-threaded child) is exact.
- `CLONE_VFORK|CLONE_VM` children share memory with the parent;
  exec in a vfork child would corrupt the parent. Supervisor logs a
  warning. mksh uses fork; posix_spawn users are the risk.
- execveat with a real dirfd resolves relative to guest cwd, not the
  fd's directory (handler cannot know fd->path). Absolute paths are
  exact.

## Process model

- clone/fork children inherit filter + SIGSYS handler and report to
  the same listener; supervisor keeps per-tracee state (guest cwd,
  exe, fd->guest-path map for dirfd-relative ops), initialized from
  a shared page each guest process carries at a fixed VA (fork copies
  it, exec handler updates exe, supervisor updates cwd on chdir via
  process_vm_writev).
- Supervisor is a child subreaper: orphaned guest descendants
  reparent to it and are reaped. It exits when the initial guest has
  exited and no tracees remain, or at the watchdog timeout
  (default 30 s, `--timeout 0` for interactive sessions; watchdog
  kills all known tracees and dumps /proc state).
- wait4/kill/getpid/getppid pass through to the host kernel: real
  PIDs are required for wait/kill semantics. Tradeoff: guest sees
  host PID numbers (large, non-1 init). Faking PID space is a later
  consistency project, not P2.

## Identity lies

- `getuid/geteuid/getgid/getegid/getgroups/getresuid/getresgid`
  answer the fake identity (`--uid/--gid`, default 0/0 root for the
  shell test; 2000/2000 = Android shell). Groups: root gets [0],
  shell gets [2000,1000,1004,1015].
- `setuid/setgid/setreuid/.../setgroups/setfsuid` pretend success
  (real uid never changes; answers stay consistent). Guest
  init/zygote will ask for these constantly.
- `uname`: Linux / dm1q / 5.15.148-android13-8 / aarch64.
- `capget` reports full caps for fake root, none otherwise;
  `capset` pretends success.
- auxv AT_UID/AT_EUID/AT_GID/AT_EGID carry the fake identity.
- File ownership in stat/statx answers is rewritten to fake uid/gid.

## Path translation

- Absolute and relative paths, dirfd-relative via the fd->path map,
  `.`/`..` normalization clamped at guest `/`.
- `chdir/fchdir/getcwd` are supervisor-side lies: tracked guest cwd,
  existence/type checked in the rootfs, pushed into the tracee's
  shared page so the exec handler resolves relative exec paths.
- Intercepted: openat/openat2, faccessat(2), newfstatat, statx,
  readlinkat, mkdirat, unlinkat, fchmodat(2), fchownat (fake
  success), utimensat, chdir, fchdir, getcwd, plus old-style
  readlink/access where the arch has them.
- ADDFD directory fix: `O_PATH` is stripped before opening in the
  supervisor (ADDFD of an O_PATH fd failed EBADF on device in P1);
  the real fd serves fstatat/dirfd uses at least as well.
- Full aarch64 + x86_64 syscall name tables generated from kernel
  UAPI headers: log lines no longer show `?`.

## /proc, /sys, /dev selective lies

- `readlink /proc/self/exe` (and thread-self) returns the guest exe
  path, updated across exec; `/proc/self/cwd` returns guest cwd.
- Fake files served as memfd: `/proc/cmdline` (verified-boot green,
  locked), `/proc/version`, `/proc/sys/kernel/hostname` (dm1q),
  `/proc/self/cmdline`.
- Blocked with ENOENT: `/dev/kvm`, `/dev/binder`, `/dev/hwbinder`,
  `/dev/vndbinder`, `/dev/binderfs*`, `/dev/ashmem`. Binder is P3;
  returning ENOENT now is honest and lets guest code take its
  no-binder path instead of talking to the host's binder.
- Passthrough: other `/proc`, `/sys` (e.g. transparent_hugepage the
  linker reads), `/dev/null|zero|random|urandom|tty|pts` etc.

## Properties

Guest bionic chooses single-area vs serialized-contexts mode by
stat'ing `/dev/__properties__`: a regular file selects the pre-split
single prop_area (open, fstat, mmap PROT_READ MAP_SHARED); a
directory selects property_info + per-context files and never falls
back. On the Edge 70 the host path is a directory, so the supervisor
must fake the stat as well as the open, or guest processes keep
reading Motorola/Android 16 properties (the P1 leak).

- Supervisor builds one prop_area at startup from the rootfs
  build.prop files (system, system_ext, product, vendor, odm;
  ro.* first-wins, others last-wins, like init), synthesizes
  canonical `ro.product.{brand,device,manufacturer,model,name}` and
  `ro.build.fingerprint` from per-partition variants, adds
  `ro.property_service.version=2`. Current bundle: 693 props,
  124,788-byte area.
- Format (clean-room, validated against real guest getprop in the
  VM, including exhaustive per-key lookup and the one long value):
  128-byte header {bytes_used, serial, magic 0x504f5250, version
  0xfc6ed0ab}; offsets relative to data start; trie split on '.',
  children BST ordered by (namelen, strcmp) -- length first;
  prop_info {serial, value[92], name[]}, short serial = len<<24,
  long values (>=92) serial = 1<<16 with offset at value[56].
- Served as one shared memfd for the session; each open ADDFDs a
  reopened dup (independent offset, shared pages) so MAP_SHARED
  serial/futex state (`__system_property_wait`) stays coherent.
- Bionic rejects the area unless st_uid == st_gid == 0 and mode is
  not group/other-writable, checked on the opened fd -- so the
  supervisor fakes stat/statx/access on `/dev/__properties__`
  (regular file, 0444, uid/gid 0, real area size) and fstat on the
  prop-area fd (tracked per tracee). The real memfd has app uid/gid
  on device and would be rejected without the fstat lie.
- `/dev/__properties__/*` (property_info, context files,
  properties_serial) returns ENOENT: no host prop files leak.
- setprop still needs a fake property_service socket (future);
  props are effectively read-only in P2, like ro.* on a real boot.


## Rootfs bundle (P2)

`rootfs-p2.tar.gz` (~4.5 MB): sh, toybox + 38 applet symlinks,
toolbox + getprop/setprop, linker64, 15-library DT_NEEDED closure
(none unresolved), runtime APEX copies, linker.config.pb, generated
`/linkerconfig/ld.config.txt` (silences the P1 linker warning,
verified parseable under qemu), build.prop files, tzdata, empty
/data/local/tmp, /proc, /sys, /dev, /linkerconfig, /odm/lib64,
/vendor/lib64. Guest files stay local; never in this repo.

## Validation in the VM

- x86_64 host rootfs (host sh/coreutils through the full
  loader+supervisor+SIGSYS exec path): `id` -> uid=0, `uname` ->
  dm1q lie, child exec, nested sh exit code 7 propagated, relative
  exec, `#!` script exec, pipe, redirect into guest /data, chdir/
  pwd/relative cat, readlink /proc/self/exe lie, /proc/cmdline lie,
  /dev/binder ENOENT, background job + wait, nonexistent command
  127, --uid 2000 identity. ~1,169 trapped syscalls in one session.
- aarch64 static cross-build; guest sh under qemu-aarch64-static
  with `--no-seccomp` (loader only; seccomp/exec cannot be validated
  under qemu-user).
- On-device test is the remaining P2 gate (commands in the delivery
  message / below).

## Known limits / next (P3)

- Binder shim is P3: fake servicemanager, transactions, death
  notifications, fd passing.
- PID space, SELinux context lies (`/proc/self/attr/current`,
  getcon), cgroups, mounts: not yet.
- Old-image mapping leak per exec; multithreaded exec; vfork exec.
- App-domain SELinux (APK) still untested; adb shell domain only.
