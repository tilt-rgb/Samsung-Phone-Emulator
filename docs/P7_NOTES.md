# P7: guest ART + app_process64 (smallest proof)

Goal: guest `app_process64` brings up ART/minimal framework and
executes a Java class (`dev.skernel.Hello`), or at least the ART
runtime starts far enough that the next blocker is visible in DIAG.

## Rootfs closure (local only, nothing proprietary in git)
- Base: P6 fix8 rootfs.
- ART apex subset (`com.android.art`): dalvikvm64, dex2oat64,
  lib64 (minus disassembler/service/tools/jdwp), javalib core jars.
- Real `app_process64` + `libandroid_runtime.so`,
  `framework.jar` + `ext.jar` (no services.jar yet).
- Full real closure of app_process64 is 238 files / 87.6 MB, so
  big libs (hwui, media, androidfw, pdfium, vulkan, GLES, sqlite,
  minikin, harfbuzz, icu, camera_client, audioclient, stagefright,
  input, sensor, mediandk, usbhost, wilhelm) are SONAME stubs
  generated from importer undefined symbols (function stubs return
  0; OBJECT stubs are 128B zero). Small real libs (<700KB) are
  pulled in for real. Versioned symbols only get a version script
  for libstatspull/libstatssocket (LIBSTATSPULL/LIBSTATSSOCKET);
  versioning other stubs breaks unversioned importers (libhwui).
- `libartpalette-system.so` + `libtombstoned_client.so` real:
  libart dlopens the palette system lib during VM init.
- `system/etc/public.libraries.txt` real; ld.config gains
  `additional.namespaces = system`, a visible `system` namespace,
  `namespace.default.visible`, default->system link with public
  libs, and `dir.system = /apex/com.android.art/bin/`.
- ART lib64 hardlinked into `system/lib64` (apex namespace path
  alone did not resolve); app tar extractor now handles hardlink
  entries (type '1') with copy fallback.
- Rootfs version marker: `p7-app-process-art`.
- Builder: `skernel/build_rootfs_p7.py` (paths are VM-local).

## Test
`p7-test` (guest sh): sets ANDROID_ROOT/DATA/ART_ROOT,
BOOTCLASSPATH=core jars+framework+ext, CLASSPATH=hello jar, then
1. `dalvikvm64 -Xbootclasspath:<core> -cp hello.jar dev.skernel.Hello`
2. `app_process64 /system/bin dev.skernel.Hello`
Hello prints P7-HELLO/P7-JAVA PASS and writes /data/p7-hello.txt;
script cats the file after each attempt. App PASS requires the
explicit `P7-JAVA PASS` marker (not alive-only). DIAG reserves
quota for guestlog dalvikvm/AndroidRuntime/nativeloader/
nativebridge + P7 markers (first filter included, fix5 lesson).

## VM validation (qemu-aarch64-static, no props/logd/binder)
- `linker64 --list /system/bin/app_process64` resolves fully.
- dalvikvm64: boot classpath accepted
  (`setting boot class path to ...core-oj.jar:...`), GC init,
  then abort: `nativebridge: Failed to get system namespace for
  loading libandroid.so` under qemu. On device, skernel provides
  props/logd/binder; whether the namespace config satisfies
  nativeloader there is the open question this APK answers.
- app_process64 under qemu: START RuntimeInit log, then silent
  exit 0 before opening jars (no prop area in qemu).
- Supervisor binary unchanged from P6 fix8 (817b332).

## Next after P7
Zygote socket/fork specialization, then system_server subset
(services.jar), then One UI Home.

## P7 fix1 (device retest 2026-12-18: app_process exit=0, no hello)
Root cause: `app_process64` does `property_get(
"ro.product.cpu.abilist64")` and returns 0 silently (log only)
when empty, before opening any jar. Guest build.prop only has
`ro.<partition>.product.cpu.abilist*`; real init synthesizes the
canonical `ro.product.cpu.abilist*`, supervisor did not.
Reproduced under qemu (no props): silent exit 0, no jar opens,
no mkdir; without ANDROID_DATA it aborts with a message instead.
Fix: supervisor `props_init` synthesizes abilist/abilist32/
abilist64 from `ro.<src>.product.cpu.*` (odm,vendor,product,
system_ext,system) and logs `skernel: abilist64=...`; logdw
mirror now includes AndroidRuntime/dalvikvm/nativeloader/
nativebridge/app_process/abilist at INFO. `p7-test` echoes
`P7 abilist64=$(getprop ...)`, passes explicit
`-Xallowinmemorycompilation -Xbootclasspath:$BOOTCLASSPATH
-classpath hello.jar` java options before cmd-dir and
`--abi-list=arm64-v8a` after it, exports DEX2OATBOOTCLASSPATH.
DIAG guest quota 10 -> 18, guestPat also matches P7 / abilist64=.
Rootfs marker `p7-fix1-abilist`. VM validation: x86 supervisor
against fix1 rootfs props prints `abilist64=arm64-v8a`, 726 props.

## P7 fix2 (rootfs tar prefix)
fix1 device photo: only 30 props, abilist64=(null), sku null,
`load guest prog: ENOENT` for P6/P7. Cause: fix1 rootfs tar was
packed without the `rootfs/` prefix (`./system/...`), so the app
extractor (dest=filesDir, expects `rootfs/...`) put the guest tree
beside an empty `rootfs/`; supervisor saw no build.props (30 seeded
props) and no guest programs. fix2 repacks with `rootfs/` prefix,
app clears the stale top-level dirs fix1 left and logs
P4A-EXTRACT-FAIL if p7-test/build.prop are missing after extract.

## P7 fix3 (device fix2: dalvikvm exit=1, app_process exit=134, no guestlog)
Reproduced under qemu-aarch64 (host dir.system lines added only
for the qemu copy; guest paths match on device). Chain of
aborts, each fixed in the rootfs (local only):
1. ld.config had only a `system` namespace, not linked to
   default: nativebridge preload of public libs loaded a second
   libc copy -> `TLS symbol "(null)" ... IE access model` abort.
   Fix: exported com_android_art/com_android_i18n/
   com_android_runtime/system namespaces (visible, non-isolated,
   full search/permitted paths, cross-links with shared_libs),
   system.links=default; bionic libs in system/lib64 are now
   symlinks to the runtime APEX like stock.
2. public.libraries.txt listed libs absent from the rootfs
   (libaaudio/libamidi/libcamera2ndk/libicui18n/libicuuc/
   libOpenMAXAL/libRS/libwebviewchromium...) -> preload fatal.
   Trimmed to libs present.
3. `Error finding namespace of apex: com_android_art` (above).
4. libicu_jni.so + core-icu4j.jar + icudt72l.dat missing and
   ANDROID_I18N_ROOT/ANDROID_TZDATA_ROOT unset -> i18n APEX
   subset added, env set in p7-test, core-icu4j on bootclasspath.
5. libGLESv1_CM stub was empty (glAlphaFunc missing for
   libandroid_runtime) -> real guest lib.
Diagnostics so this cannot hide again: p7-test captures
stdout/stderr per attempt and echoes P7-ERR lines into DIAG
(guest quota 18 -> 30, spin dropped from tier1), ART runs with
-Xuse-stderr-logger, supervisor guestlog mirror also covers
JNIHelp/ziparchive/LoadNativeLibrary/namespace at INFO.
VM validation: qemu dalvikvm64 prints P7-HELLO + P7-JAVA PASS
(exit=1 only from /data write, host path under qemu -L);
app_process64 under qemu stops at /data/dalvik-cache creation
(host /data), device provides it via p7-test mkdir.
Rootfs marker `p7-fix3-namespaces-i18n`, tar 466 entries all
with rootfs/ prefix (validated).
