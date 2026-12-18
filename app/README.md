# skernel P4a APK (app-domain proof)

Debuggable APK that runs the P3 suite inside `untrusted_app` instead of
adb shell: extracts the bundled guest rootfs to `filesDir`, runs a
capability probe (`probe.c`: memfd PROT_EXEC, anon execmem,
pidfd_getfd, seccomp-notify install/recv/send), then execs skernel
from `nativeLibraryDir` (`libskernel.so`, extractNativeLibs) running
`/system/bin/p3-test`. Output streams to the UI and logcat tag `P4A`.
Success marker: `P4A-RESULT PASS (Found 1 manager in app domain)`.

Guest files (`rootfs-p4.tar.gz`) are bundled into the APK at build
time from a local path only — never committed to this repo.

## Build (manual, no gradle)

Needs JDK 17, Android build-tools (aapt2/d8/zipalign/apksigner),
platform `android.jar`, `aarch64-linux-gnu-gcc`, a built aarch64
static-pie skernel, and the local rootfs tarball:

```bash
JAVA_HOME=/path/jdk17 \
BUILD_TOOLS=/path/build-tools \
ANDROID_JAR=/path/android.jar \
SKERNEL_BIN=/path/skernel-aarch64 \
ROOTFS_TGZ=/path/rootfs-p4.tar.gz \
OUT_APK=/path/skernel-p4a.apk \
./build.sh
```

## Install / run

```bash
adb install -r skernel-p4a.apk
adb shell am start -n dev.skernel.p4a/.MainActivity
adb logcat -s P4A
# avc denials if it fails:
adb logcat | grep -i avc
```

The test auto-runs on launch; the button re-runs it. Watchdog kills
skernel after 120 s (its own `--timeout 60` should fire first).

## v2 (2026-12-18): exit=159 SIGSYS fix
v1 probe+skernel (glibc static-pie) died instantly in untrusted_app
with exit 159 and no output: glibc startup calls set_robust_list(99)
and rseq(293) before main, both trapped by Android's app seccomp
filter. v2: probe is nostdlib raw syscalls, one named test per
process (hello, set_robust_list, rseq, memfd_exec, pidfd_getfd,
process_vm_*, seccomp_notify, ...) with a SIGSYS handler reporting
si_syscall (exit 42); skernel is built with musl (startup only calls
set_tid_address). See skernel/Makefile skernel-musl target.

P4b: after p3-test the app runs `/system/bin/p4-test`
(hwservicemanager hwbinder claim check + frame_test guest client).
Supervisor composites queued guest buffers to `filesDir/frame.bin`;
the app polls it and blits to the SurfaceView. Markers:
`P4A-RESULT PASS`, `P4B first guest frame`, `P4B-RESULT PASS`.
See docs/P4B_NOTES.md.
