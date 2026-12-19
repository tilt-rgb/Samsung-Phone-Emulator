#!/bin/bash
# Manual P4 APK build (no gradle): javac + d8 + aapt2 + zipalign + apksigner.
# Requires: JDK 17, Android build-tools (aapt2/d8/zipalign/apksigner),
# platform android.jar, aarch64-linux-gnu-gcc.
# Env: JAVA_HOME, BUILD_TOOLS (dir with aapt2), ANDROID_JAR,
#      SKERNEL_BIN (aarch64 static-pie skernel), ROOTFS_TGZ (rootfs-p5.tar.gz
#      WITH guest files — local only, never commit), OUT_APK.
set -euo pipefail
cd "$(dirname "$0")"
: "${JAVA_HOME:?}" "${BUILD_TOOLS:?}" "${ANDROID_JAR:?}" "${SKERNEL_BIN:?}" "${ROOTFS_TGZ:?}"
OUT_APK="${OUT_APK:-$PWD/skernel-p4a.apk}"
# Guard (fix45 regression): glibc static-pie supervisor dies SIGSYS
# in app domain (set_robust_list/rseq). Must be the musl build.
if [ "$(strings "$SKERNEL_BIN" | grep -c 'Fatal glibc error')" -gt 0 ]; then
    echo "ERROR: SKERNEL_BIN=$SKERNEL_BIN is glibc; use skernel-musl" >&2
    exit 1
fi
echo "skernel bin: $SKERNEL_BIN $(stat -c%s "$SKERNEL_BIN") bytes"
export PATH="$JAVA_HOME/bin:$BUILD_TOOLS:$PATH"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "== probe (aarch64 nostdlib static-pie: glibc startup dies SIGSYS in app domain)"
aarch64-linux-gnu-gcc -O2 -nostdlib -fno-builtin -static-pie -fno-stack-protector -o "$WORK/libprobe.so" probe.c
aarch64-linux-gnu-strip "$WORK/libprobe.so" || true

echo "== javac + d8"
mkdir -p "$WORK/classes" "$WORK/dex"
javac -source 8 -target 8 -cp "$ANDROID_JAR" -d "$WORK/classes" \
    src/dev/skernel/p4a/MainActivity.java
d8 --lib "$ANDROID_JAR" --min-api 26 --output "$WORK/dex" \
    $(find "$WORK/classes" -name '*.class')

echo "== aapt2 link (manifest + assets)"
mkdir -p "$WORK/assets"
cp "$ROOTFS_TGZ" "$WORK/assets/rootfs-p5.tar.gz"
aapt2 link -I "$ANDROID_JAR" --manifest AndroidManifest.xml \
    -A "$WORK/assets" -o "$WORK/unsigned.apk" \
    --min-sdk-version 26 --target-sdk-version 35

echo "== add dex + native libs"
mkdir -p "$WORK/lib/arm64-v8a"
cp "$SKERNEL_BIN" "$WORK/lib/arm64-v8a/libskernel.so"
cp "$WORK/libprobe.so" "$WORK/lib/arm64-v8a/libprobe.so"
cp "$WORK/dex/classes.dex" "$WORK/classes.dex"
(cd "$WORK" && zip -q unsigned.apk classes.dex lib/arm64-v8a/libskernel.so lib/arm64-v8a/libprobe.so)

echo "== zipalign + debug sign"
zipalign -f -p 4 "$WORK/unsigned.apk" "$WORK/aligned.apk"
if [ ! -f debug.keystore ]; then
    keytool -genkeypair -keystore debug.keystore -storepass android \
        -keypass android -alias androiddebugkey -keyalg RSA -keysize 2048 \
        -validity 10000 -dname "CN=Android Debug,O=Android,C=US" >/dev/null 2>&1
fi
apksigner sign --ks debug.keystore --ks-pass pass:android \
    --key-pass pass:android --out "$OUT_APK" "$WORK/aligned.apk"
apksigner verify --verbose "$OUT_APK" | head -3
ls -lh "$OUT_APK"
echo "APK: $OUT_APK"
