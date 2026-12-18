# skernel P4a APK (app-domain proof)

Debuggable APK that runs the P3 suite inside `untrusted_app` instead of
adb shell: extracts the bundled guest rootfs to `filesDir`, runs a
capability probe (`probe.c`: memfd PROT_EXEC, anon execmem,
pidfd_getfd, seccomp-notify install/recv/send), then execs skernel
from `nativeLibraryDir` (`libskernel.so`, extractNativeLibs) running
`/system/bin/p3-test`. Output streams to the UI and logcat tag `P4A`.
Success marker: `P4A-RESULT PASS (Found 1 manager in app domain)`.

Guest files (`rootfs-p3.tar.gz`) are bundled into the APK at build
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
ROOTFS_TGZ=/path/rootfs-p3.tar.gz \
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
