# skernel P1 — one guest binary runs

Status 2026-12-18: **P1 succeeded on device** (stock Edge 70,
Android 16): v2 ran guest toybox (`hello-from-guest`, exit 0) and
guest sh (`hello-from-guest-sh`, exit 0), ~600+ trapped syscalls,
guest linker loaded libraries from the rootfs via supervisor path
rewriting, mmap PROT_EXEC from the shell domain worked. Host
/dev/__properties__ leaked into the guest and one ADDFD failed on a
directory open (O_PATH) with working fallback -- both addressed in
P2 (`docs/P2_DESIGN.md`).

Update 2026-12-18 (v2 diagnostic build): first on-device run produced no
output and hung, log showing exactly one trapped close(5). Root cause
found by disassembly: in jump_to() gcc allocated the guest entry address
to x0, and the inline asm then did "mov x0, xzr" before "br x0" --
branching to address 0, so the guest died with SIGSEGV before its first
syscall, and the supervisor hung forever in SECCOMP_IOCTL_NOTIF_RECV
without noticing the child's death. Fixes: sp/entry pinned to x24/x25
(r12/r13 on x86_64); supervisor now poll()s the notify fd with a
waitpid check each slice and reports exit code vs killing signal;
--timeout watchdog (default 10 s) dumps /proc/<pid>/{status,wchan,stack,
syscall}, last syscall and notify count, then kills the guest; line-
buffered log; stderr progress markers; child closes the listener fd;
AT_SYSINFO_EHDR passed through; --no-seccomp diagnostic mode (loader
only, used to validate the aarch64 loader+linker under qemu-user:
guest toybox/sh print hello-from-guest). Note: no stdio between
install_filter() and send_fd() -- write() traps to a supervisor that
has no listener yet and deadlocks.

Guest: SM-S911B (Galaxy S23, `dm1q`), Android 14 / One UI 6.1.1,
fingerprint `samsung/dm1qxxx/qssi:14/UP1A.231005.007/S911BXXS8CYBD`.
Host: Motorola Edge 70, Snapdragon 7 Gen 4, 8 GB, Android 16, stock,
locked, no root. Goal remains One UI Home on screen (P5); P1 only has
to prove the guest linker/libc can come up inside our sandbox.

## What P0 established (input to P1)

- Extracted tree (`super_dump/`, local only, never in this repo):
  `system` 7.6 GB, `vendor` 2.8 GB, `product` 1.7 GB, `system_ext`,
  `odm`, `system_dlkm`, `vendor_dlkm` — all EROFS.
- 5,908 ELF files, 802 executables, 367 init services (48 Samsung),
  69 HAL service executables in `vendor/bin/hw`, 41 APEX.
- `/system/bin/linker64` is a symlink to
  `/apex/com.android.runtime/bin/linker64`. The runtime APEX payload is
  an ext4 image inside the `.apex` zip; extracted, it contains
  `bin/linker64` (2.0 MB, static, no PT_INTERP) and
  `lib64/bionic/{libc,libdl,libm}.so`. `/system/lib64/libc.so` etc. are
  symlinks into that APEX too.
- Guest rootfs mapping: `super_dump/system/system` → `/system`,
  `super_dump/vendor` → `/vendor`, `super_dump/product` → `/product`,
  `super_dump/system_ext` → `/system_ext`, `super_dump/odm` → `/odm`,
  extracted runtime APEX → `/apex/com.android.runtime`.
  Note the double `system/system`: the system partition root is the
  guest `/`, and its `system/` subdir is guest `/system`.
- First targets: `/system/bin/sh` (mksh, needs only `libc.so`) and
  `/system/bin/toybox` (needs libcutils, libcrypto, libz, liblog,
  libprocessgroup, libselinux, libc, libm, libdl + transitive closure).

## Design

Two processes, both ours, same UID, no privileges:

```
supervisor (skernel)                guest child (skernel, forked)
--------------------                -----------------------------
                                    load guest ELF + PT_INTERP linker
                                    into anonymous memory, build stack
                                    install seccomp USER_NOTIF filter
recv listener fd  <--- SCM_RIGHTS -- sendmsg(listener fd)
send "go" byte    ----------------> read(go), jump to linker entry
poll notifications, log,            guest syscalls trap to supervisor
rewrite paths, CONTINUE rest
```

### Loader (child)

- Never `execve` the guest: Android W^X forbids executing files from
  app-writable storage. Instead the child reads the guest ELF and its
  interpreter, maps `PT_LOAD` segments into anonymous memory
  (`mmap PROT_NONE`-style reserve, copy, `mprotect` to final perms —
  RX text is anonymous, like JIT memory), and jumps to the
  interpreter entry with a hand-built stack.
- Stack layout follows the kernel ABI the bionic linker expects:
  `argc, argv[], NULL, envp[], NULL, auxv[]` with `AT_PHDR/AT_PHENT/
  AT_PHNUM` (main program), `AT_BASE` (interpreter load bias),
  `AT_ENTRY`, `AT_PAGESZ`, `AT_RANDOM`, `AT_HWCAP/2`, `AT_UID`…,
  `AT_EXECFN`, `AT_SECURE=0`, 16-byte aligned at `argc`.
- The guest argv[0] is the guest path (`/system/bin/sh`), env gets
  `ANDROID_ROOT=/system` added.

### Supervisor (seccomp-notify)

- Filter traps **every** syscall (`SECCOMP_RET_USER_NOTIF`) except
  `sendmsg`/`read` on the control socket (the child needs those after
  installing the filter to hand over the listener fd — trapping them
  deadlocks; found in VM testing). Arch check kills foreign-arch
  syscalls.
- Every syscall is logged (nr, name, args). Default action:
  `SECCOMP_USER_NOTIF_FLAG_CONTINUE` — the host kernel executes it.
  This is not a security boundary (TOCTOU on pointer args is inherent
  to CONTINUE); supervisor and guest are the same app, so that is fine.
- Path syscalls are answered by the supervisor itself, never CONTINUE:
  `openat`/`openat2`, `faccessat(2)`, `newfstatat`, `statx`,
  `readlinkat` with an absolute guest path. The supervisor resolves
  the path inside the rootfs, following guest symlinks component-wise
  (their targets are absolute guest paths like
  `/apex/com.android.runtime/...` and must not escape to the host),
  performs the operation, and returns the result — for `openat`, the
  fd is installed into the guest with `SECCOMP_IOCTL_NOTIF_ADDFD`.
- Library files (`.so*`, linker) are handed over as **memfd copies**,
  not real fds: the guest linker `mmap`s segments `PROT_EXEC`, and an
  anonymous inode is far more likely to pass Android W^X/SELinux than
  a file in app-writable storage. This is the single most important
  on-device unknown (see Risks).
- P1 pass-throughs: relative paths (host cwd), `/proc`, `/sys`, `/dev`
  (host's), identity syscalls (`getuid` etc. answer host values).
  Path/identity lies are P2.
- `execve`/`execveat` return `-ENOSYS` in P1: the guest cannot spawn
  helpers yet. Shell builtins work; external commands do not. P2 must
  re-enter the loader (supervisor respawn or in-child re-exec shim).

### Where it runs

1. **Now, via adb**: static aarch64 binary + minimal rootfs in
   `/data/local/tmp` (shell domain; looser SELinux than an app, so a
   pass here is necessary but not sufficient).
2. **Later, inside an APK**: same binary as a native library/executable
   in the app sandbox, rootfs in app-private storage. Phantom-process
   limit and app-domain SELinux (execmem, memfd PROT_EXEC) become the
   gates there.

## Prototype

`skernel/skernel.c` (single file, original code, no iDroid code),
`skernel/Makefile`:

```
make                 # host build (x86_64 in the VM)
make skernel-aarch64 # static aarch64 for the Edge 70
./skernel [--log FILE] ROOTFS GUEST_PROG [ARGS...]
```

### Validation done in the VM (2026-12-18)

- **Guest userspace sanity (qemu-user)**: assembled `rootfs-min`
  (23 files, 11.8 MB; see below) and ran the real guest binaries:
  `qemu-aarch64-static -L rootfs-min rootfs-min/system/bin/sh -c
  'echo hello-from-guest-sh; id'` → `hello-from-guest-sh`,
  `uid=0(root)…`; `toybox echo` and `toybox uname -a` also work.
  Only warning: missing generated `/linkerconfig/ld.config.txt`
  (linker falls back to defaults). Note qemu `-L` only prefixes the
  interpreter/library search — guest `/system/bin` was *not* visible
  to the shell, which is exactly what the supervisor rewriting fixes.
  Seccomp-notify **cannot** be validated under qemu-user: the syscalls
  would be qemu's, not the guest's.
- **Supervisor logic (x86_64 host binary)**: built natively, ran a
  host `/bin/echo` and `/bin/cat` from a fake rootfs through the full
  loader + seccomp-notify path. Output correct, log shows every
  syscall, `openat(/etc/marker) -> <rootfs>/etc/marker : ok`, missing
  file correctly returns ENOENT to the guest. This validates ELF
  loading, auxv/stack, filter, fd passing, ADDFD, path rewriting and
  symlink resolution — everything except aarch64 specifics and
  Android SELinux/W^X.
- **Cross-compile**: `aarch64-linux-gnu-gcc -static`, stripped,
  584 KB, no dynamic dependencies.

### Minimal rootfs subset (for the adb test)

23 files, 11,762,509 bytes uncompressed, ~4.4 MB as `.tar.gz`
(duplicates included so every guest path resolves to a real file):

```
/system/bin/sh                     324,472
/system/bin/toybox                 540,408
/system/bin/linker64             2,018,840   (copy of APEX linker)
/apex/com.android.runtime/bin/linker64        2,018,840
/apex/com.android.runtime/lib64/bionic/libc.so   1,392,632
/apex/com.android.runtime/lib64/bionic/libdl.so     13,816
/apex/com.android.runtime/lib64/bionic/libm.so     233,464
/system/etc/linker.config.pb         1,237
/system/lib64/{ld-android,libc,libdl,libm}.so     (bionic copies)
/system/lib64/{libbase,libc++,libcgrouprc,libcrypto,libcutils,
  liblog,libpackagelistparser,libpcre2,libprocessgroup,
  libselinux,libz}.so              (toybox closure)
```

`sh`-only subset would be ~3.7 MB; toybox closure is included because
`toybox echo` is the cleanest success signal.

## On-device test (Edge 70, via adb)

```bash
adb push skernel-aarch64 /data/local/tmp/skernel
adb push rootfs-min.tar.gz /data/local/tmp/
adb shell
cd /data/local/tmp
chmod +x skernel
mkdir -p rootfs && tar -xzf rootfs-min.tar.gz -C rootfs
./skernel --log skernel.log ./rootfs /system/bin/toybox echo hello-from-guest
./skernel --log skernel-sh.log ./rootfs /system/bin/sh -c 'echo hello-from-guest-sh'
cat skernel.log
```

Expected: `hello-from-guest` on stdout, exit 0, and a log full of
guest syscalls with `openat(/system/lib64/...)` / `openat(/apex/...)`
rewritten into `./rootfs/...`. Send back stdout + both logs either
way — a failure log (which syscall, which errno, SELinux denial in
`adb logcat | grep avc`) is the useful artifact.

## Kill criteria / success

- **Success**: guest `toybox echo` (or `sh` builtin) prints, exit 0,
  syscall log shows the guest linker opening its libraries from the
  rootfs. P1 done; P2 (path/identity lies, execve re-entry) starts.
- **Kill/rethink**: guest linker cannot map its libraries executable
  even via memfd in the shell domain, or seccomp-notify is unavailable
  to unprivileged processes on this kernel. Either would break the
  no-root premise, not just P1.

## Risks for the on-device run

- **SELinux/W^X**: shell domain may deny `PROT_EXEC` mmap of memfd or
  anonymous RX in some policies; app domain will be stricter. The log
  + `avc` denials will tell.
- **Page size**: auxv `AT_PAGESZ` comes from `sysconf`; if the Edge 70
  kernel uses 16K pages, guest segment alignment (4K) still works but
  `mprotect` granularity changes — watch for EINVAL there.
- **Linker config**: no generated `/linkerconfig/ld.config.txt`;
  bionic falls back, but library search paths may differ from a real
  boot. `LD_LIBRARY_PATH` is ignored for system binaries; if libs are
  not found, generating a minimal ld.config is the next step.
- **Properties**: bionic reads `/dev/__properties__` (host's, passed
  through in P1) — guest may see host Android 16 properties. Harmless
  for toybox, relevant from P2 on.
- **Phantom processes**: not an issue under adb shell; will matter in
  the APK (developer-options/ADB setting, as with iDroid).
