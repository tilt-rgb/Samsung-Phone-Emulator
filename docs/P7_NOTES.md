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

## P7 fix4 (device fix3: dalvikvm exit=1 protected-region ENOMEM, app_process exit=134 no class name)
Both causes proven by disassembly + reproduction, not guessed:

1. dalvikvm exit=1: stderr ended with heap CMC + mark_compact
   bump-pointer warning + `thread.cc:4637 Unable to create
   protected region in stack for implicit overflow check.
   Reason: Out of memory size: 4096`. libart disasm:
   `Thread::InitStackHwm` uses `pthread_getattr_np` +
   `pthread_attr_getstack`, stack_end = stack base;
   `Thread::ProtectStack(bool)` does
   `mprotect(stack_end - 4096, 4096, PROT_NONE)` and on failure
   with bool=true logs that line and `exit(1)`s
   (`InstallImplicitProtection`: first try non-fatal, Touch
   recurse-down, second try fatal). Guest bionic
   `pthread_getattr_np(main)` parses `/proc/self/maps` and
   reports `stack_base = stack_VMA_end - RLIMIT_STACK`
   (8MB in untrusted_app; RLIM_INFINITY -> 8MB). Supervisor
   `build_stack` mmap'd exactly 8MB, so stack_base == mmap
   base and the guard page below it was unmapped ->
   mprotect ENOMEM -> exit(1) before any Java. CMC/uffd was a
   red herring (`ro.dalvik.vm.enable_uffd_gc=true` in product
   build.prop; qemu `-Xgc:CMC` still prints P7-HELLO/PASS).
   Kernel-level repro: mmap(8MB) + mprotect(base-4096) with
   base=end-RLIMIT -> ENOMEM at RLIMIT 8MB and 16MB; with
   64KB guard below -> success. Fix in supervisor
   `build_stack`: usable stack sized from RLIMIT_STACK
   (clamped 8MB..64MB, setrlimit cap above that) plus a 64KB
   guard margin mapped below it, sp at guard+stack_size, so
   stack_base-4096 is always mapped. x86 supervisor regression:
   guest mimicking bionic maps math + ART mprotect under the
   supervisor (incl. execve re-entry) -> STACKGUARD PASS,
   VMA 8MB+64KB, base=lo+64KB.
2. app_process exit=134 `Error: no class name or --zygote
   supplied.`: guest app_process64 disasm arg parsing: first
   loop consumes VM options until first non-`-` (cmd-dir),
   special-casing `-cp`/`-classpath` + value as option pair;
   second loop after cmd-dir only recognizes `--zygote`,
   `--start-system-server`, `--application`, `--nice-name=`;
   any other `--*` breaks the loop with className empty ->
   error + LOG_FATAL abort. `--abi-list=` is NOT a CLI option:
   app_process synthesizes it from `ro.product.cpu.abilist64`
   prop and addOption()s it. p7-test passed
   `--abi-list=arm64-v8a` after cmd-dir (fix1 belt-and-
   suspenders) -> className never set. Qemu repro (ANDROID_DATA
   on host path so dalvik-cache mkdir works, LD_PRELOAD prop
   shim answering abilist64=arm64-v8a, qemu-only, not shipped):
   current invocation reproduces the exact device error;
   without `--abi-list` it enters RuntimeInit.main, loads
   framework.jar, registers JNI, reaches commonInit (then
   fails in qemu only on missing build props in
   Build.<clinit> / no /dev/binder; device supervisor provides
   726 props + binder shim). Fix: drop `--abi-list=...` from
   p7-test; `-classpath` before cmd-dir stays (proven consumed).
Rootfs marker `p7-fix4-stackguard-noabilist`, tar 466 entries
all with rootfs/ prefix (validated, no qemu shim/test files).
DIAG P7-ERR capture unchanged; PASS still requires explicit
P7-JAVA PASS. Not yet proven on device: dalvikvm past
ProtectStack with real CMC/props, app_process RuntimeInit
commonInit + Hello under supervisor props/binder, P7-RESULT
PASS. That is exactly what the fix4 APK retest decides.

## P7 fix5 (device fix4: same ProtectStack ENOMEM in both dalvikvm and app_process)
Fix4 device photo (2026-12-19): rootfs-version=p7-fix4-stackguard-noabilist,
app_process parser fixed (no more "no class name"), but dalvikvm exit=1 and
app_process exit=1, both `thread.cc Unable to create protected region in
stack for implicit overflow check. Reason: Out of memory size: 4096`.
APK libskernel.so hash matched the fix4 build, so the guard was really
shipped; the fix4 mechanism was wrong.

Guest libc disassembly (`pthread_getattr_np`, apex-runtime libc.so):
main-thread path calls getrlimit(RLIMIT_STACK) (infinity -> 8MB), opens
`/proc/self/stat`, parses startstack (field 28) after the comm `)`, then
scans `/proc/self/maps` for the VMA containing startstack and reports
`stack_base = VMA_end - RLIMIT_STACK`, `stack_size = RLIMIT_STACK`.
It never looks at the current SP. ART InitStackHwm sets
`stack_begin = stack_base + guard_size + 4096` (main guard_size=0) and
ProtectStack mprotects PROT_NONE at `stack_begin - 4096` = stack_base.
Under skernel, /proc/self/stat was passthrough, so startstack was the
HOST kernel main stack; bionic found the host [stack] VMA, whose current
extent is far below RLIMIT_STACK, so stack_base landed unmapped and
ProtectStack died ENOMEM regardless of the fake-stack guard.

Fix5: build_stack records fake stack VMA base/top in the shared page on
every guest exec (initial child + execve re-entry); supervisor serves
fake /proc/self/stat and /proc/thread-self/stat from the real stat with
comm = guest exe basename and startstack rewritten to the fake stack
VMA end. Bionic then finds the fake stack VMA in the real maps and
stack_base = fake_top - RLIMIT_STACK = fake_base + 64KB guard, mapped.
Rootfs marker `p7-fix5-procstat-startstack`. Device retest decides
P7-HELLO / P7-JAVA PASS / P7-RESULT PASS.

## P7 fix6 (device fix5: ProtectStack passed, NoClassDefFoundError boot loader)
Fix5 device photo (2026-12-19): ART and RuntimeInit came up
(SemAffinityControl register, commonInit), then FATAL EXCEPTION
main: `java.lang.NoClassDefFoundError: Class not found using the
boot class loader`, KillApplicationHandler NPE on missing
ActivityManager, SIG 9. So fix5 fake /proc/self/stat worked;
next blocker is boot classpath completeness. p7-test had only
framework.jar+ext.jar; guest `etc/classpaths/bootclasspath.pb`
lists framework, framework-graphics, ext, telephony-common,
voip-common, ims-common, knoxsdk, tcmiface, telephony-ext,
QPerformance, UxPerformance, esecomm (+ core-icu4j). Fix6 adds
those 10 jars to the rootfs (local only) and uses the real
list/order in BOOTCLASSPATH; P7-ERR capture now head+tail so
the first error lines cannot be cut. Rootfs marker
`p7-fix6-bootclasspath`. Supervisor unchanged from fix5.

## P7 fix7 (device fix6: dalvikvm PASS, app_process still boot-loader NCDFE)
Fix6 device log (2026-12-19): dalvikvm printed P7-HELLO +
P7-JAVA PASS, app P7-RESULT PASS. app_process still died
NoClassDefFoundError boot class loader, but ziparchive probed
skernel-hello.dm, proving the hello jar WAS opened from
-classpath. Cause: AndroidRuntime::callStaticMain resolves the
class with JNI FindClass on the main thread, which uses the
boot class loader only (system_server works because
SYSTEMSERVERCLASSPATH is appended to boot). Fix7 appends
skernel-hello.jar to -Xbootclasspath for the app_process
attempt. Rootfs marker `p7-fix7-hello-bootclasspath`.
Supervisor unchanged.

## P7 fix8 (device fix7: still NCDFE boot loader)
Fix7 log identical NCDFE. Either the -Xbootclasspath option
is overridden from BOOTCLASSPATH env (hello jar not in env),
or the missing class is a framework dependency during
RuntimeInit, not Hello. Fix8 puts hello jar in both env
BOOTCLASSPATH and -Xbootclasspath, adds -verbose:class and
widens P7-ERR tail to 40 so last loaded classes are visible.
Rootfs marker `p7-fix8-verbose-class`. Supervisor unchanged.

## P7 fix9 (device fix8: still NCDFE, verbose:class silent)
Fix8 full log: same NCDFE boot loader, -verbose:class produced
no lines. Hello jar classes.dex was DEFLATED inside the jar;
every real bootclasspath jar stores classes.dex uncompressed
(ART mmaps boot dex files). Dalvikvm -cp tolerates compressed
dex (extracts), boot classpath likely drops it silently.
Fix9 repacks skernel-hello.jar with classes.dex STORED.
Rootfs marker `p7-fix9-hello-stored-dex`. Supervisor/p7-test
unchanged from fix8.

## P7 fix10 (device fix9: still NCDFE; real cause found)
`-classpath` is not an app_process vm option. Its option loop
stops at the first non-dash argument, so in
`app_process64 -X... -classpath /system/framework/skernel-hello.jar /system/bin dev.skernel.Hello`
the jar path became cmd-dir, `/system/bin` became the class
name and Hello an argument. FindClass("/system/bin") on the
boot loader is exactly the NCDFE since fix6; the .dm probe
came from CLASSPATH env. Fix10 drops `-classpath <jar>` (and
the silent -verbose:class); CLASSPATH env already carries the
hello jar, bootclasspath env/option keep it too, dex stored.
Rootfs marker `p7-fix10-no-classpath-option`.

## P7 fix11 (device fix10: still NCDFE, new dex loader line)
Fix10 log adds: `dex_file_loader.cc:431] Can't mmap dex file
/system/framework/skernel-hello.jar!classes.dex directly;
please zipalign to 4 bytes. Falling back to extracting file.`
Hello jar is opened (boot + classpath) but dex offset 41 is
not 4-aligned, so ART falls back to extraction, which
apparently does not yield a boot-classloader class here.
Fix11 zipaligns skernel-hello.jar to 4 bytes so the stored
dex mmaps directly. Rootfs marker `p7-fix11-hello-zipalign4`.

## P7 fix12 diagnostic split (fix11: aligned, still NCDFE)
Dex loader warning gone in fix11, NCDFE unchanged, so stop
guessing which class. Fix12 splits: (a) dalvikvm boot-only
Hello (full BOOTCLASSPATH incl hello, no -cp); (b) app_process
with known boot class com.android.internal.os.RuntimeInit;
(c) app_process Hello. Marker `p7-fix12-diag-split`.

## P7 fix13 (fix12 split results)
Dalvikvm boot-only Hello exit=0 PASS: boot loader resolves
Hello from bootclasspath jar. App_process RuntimeInit (known
boot class) exit=137 NCDFE: app_process dispatch/options are
the problem, not Hello. Fix13 tries app_process env-only (no
-Xbootclasspath option) and -classpath pair, then previous.
Marker `p7-fix13-app-options`.

## P7 fix14 (fix13: all app_process variants NCDFE)
Env-only and -classpath pair also exit137. Fix14 tries
--application flag and slash class name dev/skernel/Hello.
Marker `p7-fix14-application-slash`.

## P7 fix15 (fix14: application/slash also NCDFE)
Disasm libandroid_runtime start(): FindClass(RuntimeInit),
RuntimeInit.main, Shutting down VM. NCDFE may be inside
RuntimeInit.main (preForkInit/commonInit dependencies).
Fix15 runs RuntimeInit.main directly under dalvikvm boot-only.
Marker `p7-fix15-dalvikvm-runtimeinit`.

## P7 fix16 (fix15: dalvikvm RuntimeInit exit1, tail cut)
KillApplicationHandler stack visible, head of err cut by
tail -12. Fix16 captures head30+tail30 of dalvikvm-ri err.
Marker `p7-fix16-ri-head`.

## P7 fix17 jar-open instrumentation
Fix16 dalvikvm RuntimeInit failure is missing JNI natives
(expected under dalvikvm), not the NCDFE. Supervisor now
mirrors .jar/.dex/.dm opens with pid to stderr so the log
shows exactly which jars app_process opens. Marker
`p7-fix17-jar-open`.

## P7 fix18 services.jar in bootclasspath
Fix17 jar-open log: app_process opens every boot jar twice,
all ok, then NCDFE. Missing class may live in services.jar
(system_server classes referenced by framework init).
Fix18 adds services.jar to rootfs + BOOTCLASSPATH.
Marker `p7-fix18-services`.

## P7 fix19 apex boot jars
Fix18 services.jar still NCDFE. android.net.TrafficStats
(commonInit attachSocketTagger) is defined in the tethering
APEX framework-connectivity.jar, not framework.jar. Real
BOOTCLASSPATH includes APEX module jars. Fix19 extracts all
framework-*.jar + conscrypt/updatable-media/ipsec from the
guest APEX payloads into rootfs and appends to BOOTCLASSPATH.
Marker `p7-fix19-apex-jars`.

## P7 fix20 drop services/connectivity-t
Fix19: NCDFE gone, app_process now SIGSEGV 139 after
SemAffinityControl register. Duplicate classes from
services.jar / framework-connectivity-t.jar are suspects.
Fix20 drops both from BOOTCLASSPATH. Marker
`p7-fix20-no-services`.

## P7 fix21 services back, connectivity-t out
Fix20 (apex only) NCDFE returned: missing class is in
services.jar too. Fix21 = fix19 minus connectivity-t.
Marker `p7-fix21-services-apex`.

## P7 fix22 connectivity-t back
Fix21 (services+apex, no connectivity-t) NCDFE again.
Fix19 (all three) SIGSEGV. Missing class is in
framework-connectivity-t.jar. Fix22 restores it (=fix19
classpath) to confirm SIGSEGV and hunt crash. Marker
`p7-fix22-all-jars`.

## P7 fix23 verbose gc/class/jni
Fix22 SIGSEGV after SemAffinityControl, check:jni silent.
Fix23 adds -verbose:gc -verbose:class -verbose:jni to final
app_process. Marker `p7-fix23-verbose`.

## P7 fix24 zygote attempt
Fix23 verbose silent, SIGSEGV after SemAffinityControl
(second-last register; then jni_common/PerfLog/ReliableWrite).
Fix24 also tries --zygote --start-system-server.
Marker `p7-fix24-zygote`.

## P7 fix25 libadbconnection stub
Fix24 zygote abort: ART plugin libadbconnection.so not
found. Fix25 adds empty stub .so to rootfs system/lib64.
Marker `p7-fix25-adbconn`.

## P7 fix26 zygote interpreter only
Fix25 plugin stub accepted, same SIGSEGV after SemAffinity.
Fix26 zygote with -Xint (no JIT). Marker `p7-fix26-xint`.

## P7 fix27 -Xint app_process + exit capture fix
Fix26 log: final app_process exit echo was bogus (script
echoed $? after zygote attempt; app_process still SIGSEGV
after SemAffinity). -Xint zygote exited 1 silently, empty
stderr. Fix27 captures exits immediately, tries app_process
Hello -Xint, zygote -Xint with/without --start-system-server,
merged output with byte counts. Marker `p7-fix27-xint-app`.

## P7 fix28 -Xusejit:false
Fix27: all -Xint attempts exit=1 bytes=0 (libart string:
"-Xusejit:true and -Xint cannot be specified together";
guest props likely set usejit). Fix28 uses -Xusejit:false.
Marker `p7-fix28-nojit`.

## P7 fix29 crash handler LD_PRELOAD
Fix28: -Xusejit:false still SIGSEGV after SemAffinity, so
crash is native init, not JIT. Fix29 preloads
libskernel-crash.so (musl, own source crash_handler.c)
printing fault/pc/lr/sp/x0/x1 on SIGSEGV/BUS/ABRT.
Marker `p7-fix29-crash`.

## P7 fix30 crash handler nostdlib
Fix29 handler was linked against glibc libc.so.6 (the
"musl" gcc is aarch64-unknown-linux-gnu): CANNOT LINK.
Fix30 rebuilds clang --target=aarch64-linux-musl -nostdlib
+ static libc.a, no DT_NEEDED. Marker `p7-fix30-crash2`.

## P7 fix31 fake rt_sigaction(34)
Fix30 crash handler revealed real abort: AsynchronousClose-
Monitor "setting blocked thread signal handler failed: No
such file or directory", pending IOException, ART abort.
libandroidio async_close_monitor_static_init sigaction(34).
Supervisor now fakes rt_sigaction success for 34 like SIGSYS.
Marker `p7-fix31-sig34`.

## P7 fix32 sigaction interposer
Fix31 supervisor fake rt_sigaction(34) never triggered (no
log line), still ENOENT abort: host app seccomp likely
errnos it before supervisor. Fix32 LD_PRELOAD lib also
interposes sigaction(), faking success for 34, forwarding
others raw. Marker `p7-fix32-sig34b`.

## P7 fix33 bionic sigaction struct
Fix32 log: sigaction(34) faked x2 then stack corruption
SIGABRT. Cause proven: interposer compiled with glibc
headers, sizeof(struct sigaction)=152B; bionic is 32B
(flags@0 handler@8 mask@16 restorer@24, guest libc disasm).
memset(old,0,152) smashed caller canary. Fix33 explicit
32B struct. Marker `p7-fix33-sig34c`.

## P7 fix34 crash dump maps/regs
Fix33 log: no stack corruption, sig34 faked, now SIGSEGV
139 after SemAffinityControl register, fault=0,
pc=...a09c, lr=pc-0x24, x0 tagged heap ptr,
x1=0x5c000000. No maps in log, pc unresolvable.
Fix34 crash handler nostdlib raw syscalls: dumps x0-x30,
insns pc-16..pc+12, stack qwords, /proc/self/maps lines
covering pc/lr with pc-off/lr-off; logs every sigaction
(sig/flags/handler). Marker `p7-fix34-crashdump`.

## P7 fix35 ucontext alignment
Fix34 log: crash dump shifted one qword (printed pc=real sp,
printed sp=real x30, stack qwords were code, no map lines).
Cause proven: kernel sigcontext.__reserved[4096] is
__aligned__(16), so uc_mcontext starts at offset 176, not
168 (8+8+24+128); manual struct omitted alignment pad.
glibc aarch64 offsetof: mcontext=176 regs=184 sp=432 pc=440.
Also si_addr is at siginfo offset 16, not 128. Maps dump now
streams line-by-line (64K buffer truncated before high
mappings) and reports maps-bytes/matched. Marker
`p7-fix35-uctx`.

## P7 fix36 duplicate libart across namespaces
Fix35 log: pc-off=0x109c in /memfd:skernel-lib r-xp
fileoff 0x4000, fault=0x278, insn ldr x24,[x8,#0x278]
x8=0, after SemAffinityControl register. Insn fingerprint
search over guest libs: libopenjdkjvm.so JVM_NativeLoad
+0x78 (file 0x509c). Disasm: x8 = GOT[0x8238] =
&art::Runtime::instance_, ldr x8,[x8] = instance_ == NULL,
then instance_->java_vm_ (+0x278) deref. ART is running, so
libopenjdkjvm bound to a SECOND libart copy whose instance_
was never set: duplicate load across linker namespaces
(rootfs hardlinks APEX art libs into /system/lib64, search
paths list /system first, supervisor memfd delivery breaks
inode dedup, and ld.config link shared_libs did not include
art libs on most links). Fix36: add art libs (libart,
libartbase, libdexfile, libopenjdkjvm, libjavacore,
libopenjdk, libandroidio, libnpt, libprofile, libsigchain,
libnativebridge, libartpalette, libart-compiler,
libart-dexlayout) to every namespace link shared_libs in
linkerconfig/ld.config.txt; supervisor hal-open mirror now
also logs libart/libopenjdk/libjavacore/libandroid_runtime
opens with pid+path to correlate which copy loads where.
Marker `p7-fix36-artns`.

## P7 fix37 JNI libs for ZygoteInit/SystemServer
Fix36 log: JVM_NativeLoad SIGSEGV gone. ZygoteInit.main runs
Java, dies UnsatisfiedLinkError libstats_jni.so not found at
StatsLog.<clinit> via FrameworkStatsLog.write ZygoteInit:1030.
app-crash (RuntimeInit.commonInit TrafficStats) dies on
libframework-connectivity-tiramisu-jni.so. Both live in APEX
payloads (os.statsd / tethering), not system/lib64. Fix37
adds to rootfs/system/lib64 (all ld.config namespaces are
non-isolated, /system searched first): seeds libstats_jni,
libframework-connectivity-tiramisu-jni,
libframework-connectivity-jni, libandroid_servers (System-
Server loadLibrary), libservices, librs_jni, libvkjni,
libaudioeffect_jni, libmediacapture_jni, plus full
DT_NEEDED closure = 157 libs, 27.7MB uncompressed, zero
unresolved (vendor/system_ext/adbd-apex libs included).
Skipped libmedia_jni/libheifcodec_jni closures (~20/18MB,
not early path). Rootfs contents only, no guest files in
repo. Marker `p7-fix37-jnilibs`, handler fix37.

## P7 fix38 streamline (hang + P6 frame seq)
Fix37 device run hung / log truncated mid app_process-env-only,
app_process-runtimeinit exit137, P6A FAIL frames=-51 frameSeq=39.
Causes proven from script/app code, not guest: (1) old p7-test
had 11 attempts x 25-35s timeouts (worst ~325s) but MainActivity
gave supervisor --timeout 90, so supervisor killed guest at 90s
before script finished; with JNI libs present attempts now run
longer/block (preload, zygote socket accept, binder wait), so
total blew the budget and looked hung. (2) g_frame_seq is
per-supervisor-process and resets each stage; MainActivity
computed frames6 = lastFrameSeq - seqBefore6 across stages
(39 - 90 = -51). Fix38: p7-test decisive attempts only
(dalvikvm 15s, app-crash 20s, zygote-crash 25s, zygote-ss-crash
30s; sum <=90s), P7-TIME timestamped progress, tail capture per
attempt, killall leftovers on timeout (exit124 = blocked, named);
MainActivity P7 supervisor --timeout 120 / runProcess 140 so
script prints P7-TEST DONE itself, probe timeout 15->5s, stage
runProcess 120->75s, frame poller state + frame.bin reset before
P5/P6 and frames counted stage-locally. Marker
`p7-fix38-streamline`, handler fix38.

## P7 fix39 statsd symbol / shadow libs
Fix38 log: run completes P7-TEST DONE. dalvikvm exit0;
app-crash exit124 TIMEOUT but stderr shows P7-HELLO/P7-JAVA
PASS then "Shutting down VM" hangs (shutdown, not main;
zygote path priority). zygote/zygote-ss exit0, die
UnsatisfiedLinkError cannot locate write_buffer_to_statsd
referenced by libstats_jni at StatsLog.<clinit>
ZygoteInit:1030. Cause proven: symbol exported by APEX
os.statsd libstatssocket.so (212936B); rootfs already had
older 67928B libstatssocket.so without it, so fix37
DT_NEEDED closure skipped it (name present = assumed ok).
Audit of all undefined symbols of the 157 fix37 libs vs
rootfs exports found same shadowing pattern: rootfs copies
were VNDK/stub versions (libjnigraphics/libandroid/
libtinyalsa 3664B stubs; libinput/libaudioclient/libmedia/
libsensor/libusbhost/libhwui/libstatspull small old copies)
lacking symbols the added libs need. Fix39 replaces with
real system/APEX copies: libstatssocket+libstatspull
(APEX statsd), libaudioclient, libinput, libmedia,
libsensor, libtinyalsa, libusbhost, libjnigraphics,
libandroid, libhwui (13MB, needed for One UI anyway),
plus DT_NEEDED closure additions (libxml2, libnblog,
libaudiomanager, libmedia_omx, libskcodec, etc).
Re-audit: remaining unresolved only libc string/scudo
symbols (audit parse artifact, IFUNC type column shift).
Rootfs contents only, no guest files in repo.
Marker `p7-fix39-statsd`, handler fix39.

## P7 fix40 preload regression (fix39 shadow replacements)
Fix39 log: dalvikvm exit134 nativeloader F preloading
libandroid.so cannot locate _ZN7android7ObbFileD2Ev; app/
zygote exit1; P6 bootanimation CANNOT LINK ICamera
asInterface (libmedia), frames=90 was stale P5 seq re-read
by frame poller after reset. Cause: real libandroid/
libjnigraphics/libhwui replaced stubs without completing
their DT_NEEDED symbol closure (ObbFile in real
libandroidfw, hwui needs pdfium/vulkan/mediandk...), and
fix39 rootfs libcamera_client was a stub lacking ICamera.
Audit decision: only 12+1+11 symbols from those three are
needed by fix37 added libs (android_res_*/tag_socket,
AndroidBitmap_getInfo, ABitmap/ACanvas/APaint), so revert
to fix38 stubs augmented with exactly those symbols
(return-0; tag/res semantics ok early, ABitmap not called
early) instead of pulling pdfium/stagefright closure.
Restore real libcamera_client, add missing
lib-platform-compat-native-api. DT_NEEDED-scope audit
(public preload + bootanimation closure + 157 fix37 libs,
weak undefs excluded): iter1 bad=0. MainActivity frame
poller ignores frame.bin older than stage start (stale
seq). Marker `p7-fix40-preload`, handler fix40.

## P7 fix41 androidfw stub sret crash at preload
Fix40 log: P6A PASS frames223, dalvikvm exit0, zygote and
zygote-ss reach "Zygote begin preload" then SIGSEGV139,
pc in [anon:dalvik-LinearAlloc] pc-off 0x56b8 insn garbage,
lr libandroid_runtime.so vaddr 0x1f3c34. Disassembly: lr is
return from blr vtable slot 0x28 (unique_ptr<AssetsProvider>
destructor) in ApkAssets native load path, after
ZipAssetsProvider::Create + MultiAssetsProvider::Create.
Cause proven: rootfs libandroidfw.so was a 78424B stub whose
functions are 8-byte return-0; Create returns unique_ptr via
sret pointer, stub never writes it, caller destructs
uninitialized stack garbage as AssetsProvider -> vtable slot
jumps into LinearAlloc data. Same stub pattern in
libminikin/libharfbuzz_ng/libsqlite (font/db preload path).
Fix41: real libandroidfw (645728B), libminikin,
libharfbuzz_ng, libsqlite from guest tree; DT-scope symbol
audit missing=0 for all four. Add framework-res.apk
(42MB, preloadResources target, was missing) +
etc/fonts.xml + Roboto/DroidSans subset. Marker
`p7-fix41-androidfw`, handler fix41. Rootfs contents only,
no guest files in repo.

## P7 fix42 libjavacrypto at preloadResources
Fix41 log: P6A PASS frames395, dalvikvm exit0, zygote and
zygote-ss "begin preload" OK, die preloadResources
UnsatisfiedLinkError libjavacrypto.so not found via
OverlayConfig.getZygoteInstance /
AssetManager.createSystemAssetsInZygoteLocked.
libjavacrypto lives in conscrypt APEX payload (225808B);
rootfs libcrypto/libssl already real with same exports as
conscrypt copies (audit: covers javacrypto undefs), so
only libjavacrypto.so added to system/lib64. loadLibrary
audit of framework jars: remaining missing lib*.so strings
are Samsung voice/monochrome/uibc, not preload path.
Marker `p7-fix42-javacrypto`, handler fix42. Rootfs
contents only, no guest files in repo.

## P7 fix43 hwui stub JNI registration at preloadDrawables
Fix42 log: preloadResources advanced to preloadDrawables,
died UnsatisfiedLinkError No implementation found for
android.graphics.Paint.nInit(). Cause proven: Paint natives
are registered by libhwui register_android_graphics_classes
(libandroid_runtime imports it + GraphicsStatsService from
libhwui); rootfs libhwui was the fix40 asm stub whose
register function was return-0, so no graphics natives
existed. Real libhwui closure audited: 204 libs, 75MB
guest total, 62 missing in rootfs (pdfium/stagefright/
codec2/drm...) plus stub libvulkan/libmediandk/libpdfium;
deferred until real rendering. Fix43: own nostdlib stub
libhwui (skernel/hwui_stub.c + generated table) registering
generic dummy implementations for 918 android.graphics
native methods across 79 classes (extracted from
framework.jar dex declarations), excluding BLASTBufferQueue/
SurfaceTexture/GraphicBuffer which libandroid_runtime
registers itself; GraphicsStatsService registered by its
own entry point. Dummy semantics: zeroed arena pointers for
long-returning creators, no-op function for
finalizer/release-func getters, true for boolean success,
400 for font weight, empty string/arrays, null objects.
Preload only; real rendering still needs real libhwui.
Marker `p7-fix43-hwuistub`, handler fix43. Rootfs contents
only, no guest files in repo.

## P7 fix44 hwui stub outline atomics
Fix43 log: REGRESSION CANNOT LINK app_process64/bootanimation
cannot locate __aarch64_ldadd8_relax referenced by memfd lib;
dalvikvm still PASS. Cause: hwui stub compiled by clang with
outline atomics (default for armv8-a+lse target), emitting
compiler-rt helper calls bionic does not provide. Fix44:
rebuild hwui stub (and crash handler) with
-mno-outline-atomics; audit of all rootfs system/lib64 .so
undefined symbols found libhwui was the only __aarch64_*
offender; rebuilt stub undefined is only strlen (libc).
Marker `p7-fix44-hwuistub`, handler fix44. Rootfs contents
only, no guest files in repo.

## P7 fix45 hwui stub SONAME
Fix44 log: P6A PASS frames163, CANNOT LINK app_process64
cannot find "libhwui.so" from verneed[3] in DT_NEEDED list
for /memfd:skernel-lib. Cause: hwui stub rebuilt in
fix43/44 without -Wl,-soname; supervisor delivers libs via
memfd, so bionic linker identifies loaded lib only by
DT_SONAME and cannot match DT_NEEDED libhwui.so. Fix45:
rebuild hwui stub with -Wl,-soname,libhwui.so (keeping
-mno-outline-atomics); audit of every .so in rootfs found
only libhwui.so and libskernel-crash.so missing SONAME,
both fixed, re-audit clean. Marker `p7-fix45-hwuisoname`,
handler fix45. Rootfs contents only, no guest files in repo.

## P7 fix46 supervisor musl (fix45 packaging regression)
Fix45 log: probe PASS, then every stage skernel exit=159
(SIGSYS) immediately; DIAG blocks were stale logs from prior
runs. Cause proven by APK contents: libskernel.so was
989800 bytes, exactly skernel-aarch64 (glibc static-pie),
not skernel-musl (335624). glibc startup calls
set_robust_list/rseq, trapped by untrusted_app seccomp --
same death as P4a v1. Fix46: package skernel-musl, and
app/build.sh now refuses a glibc SKERNEL_BIN (strings check
for "Fatal glibc error") so this cannot recur silently.
Marker `p7-fix46-musl`, handler fix46. Rootfs contents
only, no guest files in repo.

## P7 fix47 hwui dummy RefBase shape
Fix46 log: hwui stub registered 79 classes/918 methods,
app-crash timeout124, zygote/zygote-ss SIGSEGV139 after
SemAffinityControl register, pc-off=0x8fa4 lr-off=0x8f94 in
libandroid_runtime (vaddr 0xebfa4/0xebf94), insn
ldr x16,[x8,#8] with x8 null. Cause proven by disassembly:
pc is VirtualRefBasePtr.nDecStrong (method table at
0x24b8a8: nIncStrong=0xebf50, nDecStrong=0xebf74); it
decStrong's the native ptr (refcount at +8) and on old==1
calls vtable[1]. The hwui stub dummy objects were zeroed
arena, so a Bitmap dummy wrapped in VirtualRefBasePtr got
refcount 0->1 on incStrong and crashed on decStrong with
null vtable. Fix42 reached preloadDrawables because the old
asm A* stubs returned 0. Fix47: dummy_obj now writes a
no-op vtable and a large RefBase strong count (0x10000000).
Marker `p7-fix47-refbase`, handler fix47. Rootfs contents
only, no guest files in repo.

## P7 fix48 hwui stub android.util.PathParser
Fix47 log: preloadDrawables advanced past Paint.nInit and
the RefBase dummy, died UnsatisfiedLinkError No
implementation found for android.util.PathParser.
nCreatePathDataFromString. Cause proven: real libhwui
register_android_graphics_classes also registers classes
outside android.graphics; strings audit of real libhwui
shows only android/util/PathParser and android/util/Size
(Size has no natives) outside graphics. Fix48: stub table
regenerated from framework.jar native declarations including
PathParser (9 methods, dummy RefBase-safe semantics);
80 classes, 927 methods. Marker `p7-fix48-pathparser`,
handler fix48. Rootfs contents only, no guest files in repo.

## P7 fix49 libcompiler_rt at preloadSharedLibraries
Fix48 log: preloadResources COMPLETE (64+41 resources),
died preloadSharedLibraries dlopen libcompiler_rt.so not
found. preloadSharedLibraries loads only "android" (already
present, augmented stub) and, on 64-bit, "compiler_rt".
Fix49: real guest system lib64/libcompiler_rt.so (56112B,
SONAME present, NEEDED only liblog/libc/libm/libdl, all
already in rootfs) added to system/lib64. Note:
preloaded-classes still absent (17367 entries in guest);
preloadClasses skips it gracefully, adding it risks
timeout/many class-init walls, deferred deliberately.
Marker `p7-fix49-compilerrt`, handler fix49. Rootfs
contents only, no guest files in repo.

## P7 fix50 abort capture + hyphen-data
Fix49 log: zygote/zygote-ss exit134 SIGABRT after begin
preload, stderr 53KB, abort reason cut by head/tail
P7-ERR-SNIP. PC resolved: map fileoff 0x50000 + pc-off
0x450b0 = vaddr 0x950b0 = guest libc abort@@LIBC (0x95008)
+0xa8, i.e. abort() was called, reason unseen. Next preload
step after shared libraries is preloadTextResources
(hyphenation); rootfs had no system/usr/hyphen-data.
Fix50: (1) p7-test prints P7-KEY block grepping the whole
capture for abort/FATAL/Check failed/Exception/preload/
hyphen/not-found lines (tail 60) before head+tail, so the
abort reason cannot be snipped; (2) guest hyphen-data
(106 files, 2.1MB) added -- hypothesis, not proven cause.
Marker `p7-fix50-hyphen`, handler fix50. Rootfs contents
only, no guest files in repo.

## P7 fix51 fake unshare/mount at nativeInitNativeState
Fix50 log: preload COMPLETE (end preload, ZygotePreload
715ms, ZygoteInit 1040ms), then Unable to fetch Zygote/USAP
socket fd, JNI FatalError Failed to unshare() at
Zygote.nativeInitNativeState (ZygoteInit.main:1063).
nativeInitNativeState unshares the mount namespace and
remounts / MS_SLAVE|MS_REC; untrusted_app cannot create
namespaces. Guest namespace is already virtual via supervisor
path translation, so fix51 supervisor fakes unshare/mount/
umount2/setns/chroot success with named log lines
(sk... fake unshare(flags=...) / fake mount(src tgt fstype
flags)). p7-test P7-KEY grep widened with unshare/socket/
system_server/runSelectLoop. Next expected walls: zygote
socket fd (ANDROID_SOCKET_zygote not provided by init),
startSystemServer fork, runSelectLoop. Marker
`p7-fix51-unshare`, handler fix51. Own source only, no guest
files in repo.

## P7 fix52 mount interposer in preload lib
Fix51 log: fake unshare(flags=0x20000) worked, preload
complete again, then JNI FatalError Failed to mount() rootfs
as MS_SLAVE (Zygote.cpp:2229). No supervisor fake-mount log
line: host app seccomp ERRNOs mount() before seccomp-notify
sees it, same as rt_sigaction(34) in fix31/32. Fix52:
mount/umount2/umount/setns/chroot interposers added to the
LD_PRELOAD crash lib (nostdlib, SONAME, -mno-outline-atomics,
no undefined), logging SKERNEL-CRASH mount faked fix52 with
src/tgt/fstype/flags and returning 0; guest namespace is
already virtual via supervisor path translation. Marker
`p7-fix52-mount`, handler fix52. Own source only, no guest
files in repo.

## P7 fix53 zygote init sockets from supervisor
Fix52 log: mount/umount2 faked, preload complete again, then
ZygoteServer.createManagedSocketFromInitSocket died listen
ENOTSOCK on fd 29. The host app env leaks the host zygote's
ANDROID_SOCKET_zygote=29, a non-socket in the guest. Fix53:
supervisor plays init -- creates stream sockets bound to the
guest abstract names /dev/socket/zygote and
/dev/socket/usap_pool_primary (init.zygote64.rc), listens,
moves them to high fds (190/191, no CLOEXEC, survive fork +
guest execve), strips inherited ANDROID_SOCKET_* and passes
ANDROID_SOCKET_zygote / ANDROID_SOCKET_usap_pool_primary env
to the guest. Supervisor keeps its copies bound (never
accepts; guest zygote does), so a second attempt reuses the
listener. p7-test prints the env values. Host VM test (x86
supervisor, leaked ANDROID_SOCKET_zygote=29): env replaced
with 190,191, listen ok on both, guest connect to
/dev/socket/zygote reached the listener, accept+read ok.
Marker `p7-fix53-zygotesock`, handler fix53. Own source
only, no guest files in repo.

## P7 fix54 -Xzygote for forkSystemServer
Fix53 log: plain zygote reached "Accepting command socket
connections" and stayed alive to the 25s timeout (exit124) --
zygote server up. zygote-ss reached forkSystemServer, died
Check failed runtime->IsZygote() "runtime instance not
started with -Xzygote" in ZygoteHooks.nativePreFork.
Guest init.zygote64.rc: app_process64 -Xzygote /system/bin
--zygote --start-system-server --socket-name=zygote.
Fix54: both zygote tries in p7-test get -Xzygote (vm option,
before /system/bin) and --socket-name=zygote, matching real
init; -Xuse-stderr-logger/-Xusejit:false/-Xbootclasspath
kept (skernel needs). Marker `p7-fix54-xzygote`, handler
fix54. Own source only, no guest files in repo.

## P7 fix55 guest fd allowlist
Fix54 log: plain zygote Accepting command socket connections
alive to timeout; zygote-ss forkSystemServer died JNI
FatalError "(system_server) Not allowlisted (3):
/data/data/dev.skernel.p4a/files/p7.log" in
nativeForkSystemServer. Cause: supervisor --log FILE opened
without CLOEXEC as fd 3, inherited by every guest descendant.
Fix55: guest child closes all fds except stdio, seccomp ctrl
socket (closed after go) and init sockets 190/191 before
loading guest, logging "guest fd audit fix55 fd=N keep/close
target" per fd; --log fopen gains CLOEXEC. Supervisor keeps
its copies (log, props memfd, logdw/property listeners).
Host VM test: audit showed fd3 p7.log close, props/listeners
close, 190/191 keep, guest ran. Marker
`p7-fix55-fdallowlist`, handler fix55. Own source only, no
guest files in repo.

## P7 fix56 fd stat/readlink/getsockname guest namespace
Fix55 log: fd audit closed fd3 p7.log, kept 190/191, plain
zygote Accepting command socket connections alive to timeout;
zygote-ss forkSystemServer died JNI FatalError "(system_server)
Unable to stat 4". Disassembly of guest libandroid_runtime:
FileDescriptorInfo::CreateFromFd fstat(fd) loop (EINTR retry),
called from FileDescriptorTable::Create over fds_to_ignore
(fdsan-tagged fds + usap/eventfd/datagram globals) in
ForkCommon pre-fork; readlink /proc/self/fd/<n> then allowlist
check on the path. Also proven: android_get_control_socket
(libcutils disasm) validates getsockname sun_path ==
"/dev/socket/<name>", our abstract skernel-<pid>-/dev/socket/
zygote fails, hence "Unable to fetch Zygote/USAP socket file
descriptor" and globals -1.
Fix56 supervisor: getsockname/getpeername rewrite abstract
skernel-* names to guest filesystem path; readlinkat
/proc/self/fd/<n> answers recorded guest path (binder/props/
socket/rootfs) instead of host/memfd/anon_inode target;
fstat on a recorded fd whose real fd is gone answers a stat
consistent with the recorded guest path and logs
"fstat fix56 ... record=... real=failed faked" naming fd 4.
resolve_for unknown dirfd no longer leaves guest_abs
uninitialized. Host VM synthetic x86 guest: readlink guest
path before/after close, fstat closed recorded fd ok,
getsockname fd190 -> /dev/socket/zygote. Marker
`p7-fix56-fdstat`, handler fix56. Own source only, no guest
files in repo.

## P7 fix57 fd records cleared on close, getsockname length
Fix56 log: fstat fix56 fd4 record=
/system/lib64/libartpalette-system.so real=failed faked, then
Not allowlisted (4) that path; getsockname rewrite had trailing
garbage ("/dev/socket/zygote<junk>") and Unable to fetch socket
persisted. Causes proven in code: close handler only forgot
non-NORMAL records, memfd-delivered libs are FDK_NORMAL, so
their records went stale after close; abstract socket names are
not NUL-terminated and snprintf %s read past ulen. Fix57:
close forgets every record kind; close_range handler forgets
range (except CLOSE_RANGE_CLOEXEC); dup/dup3 intercepted for
NORMAL too (record copied, dup3 overwrite drops stale target;
install_fd_into now sets SECCOMP_ADDFD_FLAG_SETFD, dup3 to a
chosen fd failed EINVAL before); record_fd_kind clears sibling
duplicates; getsockname/getpeername bound abstract name by
ulen. Host VM synthetic x86 guest (not device proof): readlink
/proc/self/fd/3 guest path, gone after close, getsockname fd190
len=21 path=/dev/socket/zygote exact, dup/dup3=42/close_range
ok. Marker `p7-fix57-fdrecords`, handler fix57. Own source
only, no guest files in repo.

## P7 fix58 dup regression / log spam
Fix57 log: P4A/P5A/P6A PASS (libgui_test exit134 decStrong after
PASS frames=90 is pre-existing, same in fix56), but run much
slower (P6 frames110 vs 374) and P7 supervisor watchdog-killed
120s during dalvikvm attempt, only 13469 syscalls, dalvikvm
spinning mmap/mprotect/munmap/prctl SVMA. Fix57 changes that can
stall/break guest: NORMAL dup/dup3 ADDFD-installed (dup3 SETFD
onto occupied target can fail; pidfd_getfd+ADDFD per dup slow)
and per-call stderr readlink/getsockname logging into the
pipe->UI stream (linker readlinks per library). Fix58: NORMAL
dup/dup3 not intercepted (kernel dup; dup3 target record cleared
only), special-kind dup ADDFD failure falls back to continue,
readlink/close_range stderr logs removed, getsockname log once.
Close/close_range record clearing and getsockname ulen bound
kept. Marker `p7-fix58-dupfix`, handler fix58. Own source only.

## P7 fix59 fd tombstone /dev/null
Fix58 log: all attempts complete, plain zygote Accepting
command socket connections alive to timeout, zygote-ss
forkSystemServer died "Unable to stat 4" again (record cleared
on close in fix57, so no fstat fake). Guest fdsan
fds_to_ignore still lists fd4 (libartpalette-system.so memfd
opened by linker, closed, fdsan entry stale).
FileDescriptorInfo fstats it, then allowlist-checks readlink
path: no record -> Unable to stat (fix58), stale real path ->
Not allowlisted (fix56). Fix59: closed NORMAL fd leaves a
tombstone record naming /dev/null (in guest libandroid_runtime
allowlist strings); fstat fake answers char device, readlink
/proc/self/fd answers /dev/null, real fd stays closed, later
open reusing the number overwrites the record, tombstone
readlink only answers while real fd is gone (passthrough reuse
falls through). close_range tombstones range likewise.
Marker `p7-fix59-tombstone`, handler fix59. Own source only.

## P7 fix60 inherited fd close + readlink guest path
Fix59 log: fd4 tombstone faked (fstat record=/dev/null), then
forkSystemServer died "Not allowlisted (10):
/data/data/dev.skernel.p4a/files/rootfs/system/bin/p7-test".
fd10 is the guest sh script fd inherited through timeout/env
into app_process (no fd record in that tracee, so readlink
/proc/self/fd fell through to the real host path). Fix60:
p7-test run_try closes inherited fds 3-63 in a subshell before
exec (init sockets 190/191 kept, parent sh keeps script fd);
supervisor readlink /proc/self/fd fallback for record-less fds
translates the host rootfs prefix back to the guest path and
answers /dev/null for other host paths (defense in depth).
Marker `p7-fix60-fdclose`, handler fix60. Own source only.

## P7 fix61 exec fd close in supervisor (mksh fd>=10 reserved)
Fix60 log REGRESSION: all P7 attempts exit127 bytes=0 instantly.
Proven in guest mksh under qemu (VM): redirections on fds >=10
are reserved by mksh; eval "exec 10<&-" prints "10: inaccessible
or not found" and, exec being a special builtin, kills the
subshell with 127 before timeout ever runs. Closing 3-63 in
p7-test therefore cannot work. Fix61: p7-test run_try back to
plain timeout invocation; supervisor guest_exec closes every
fd >2 except init sockets 190/191 when exec'ing app_process64
(close_inherited_fds in the SIGSYS exec handler, after
close_cloexec_fds), so the sh script fd10 never reaches zygote
and its forkSystemServer fd allowlist scan. New run_try shape
verified rc=0 in guest mksh under qemu (VM only, not device).
Marker `p7-fix61-execfd`, handler fix61. Own source only.

## P7 fix62 guest fd dir enumeration (supervisor /proc/self bug)
Fix61 log: attempts complete, plain zygote Accepting, zygote-ss
forkSystemServer still died "Not allowlisted (10):
/system/bin/p7-test" (guest path via fix60 readlink fallback).
Cause proven in code: close_inherited_fds/close_cloexec_fds opened
"/proc/self/fd" with MAGIC_DIRFD, which the supervisor performs
as-is in its OWN process and ADDFDs the directory into the guest,
so getdents listed the supervisor's fds, not the guest's; the sh
script fd10 was never closed. Fix62: open_guest_fd_dir() builds
/proc/<guest-pid>/fd (getpid not intercepted, manual path build,
handler TLS) for both close helpers; readlink /proc/self/fd
fallback answers /dev/null for closed fds and for record-less
rootfs guest paths (not allowlisted either), with supervisor log
lines readlink fd fix62 / close fd10 fix62 naming the record.
Marker `p7-fix62-fdproc`, handler fix62. Own source only.

## P7 fix63 FIFO fd in forkSystemServer scan
Fix62 log: fd10 gone, zygote plain Accepting, zygote-ss
forkSystemServer died "Unsupported st_mode for FD 49: FIFO".
fd4 tombstone fstat already answers S_IFCHR (mode 020666,
passed). fd49 is a live pipe with no fd record (pipe/pipe2 not
recorded; likely Looper wake pipe). Fix63 supervisor: for
app_process tracees, fstat on fd>2 that is FIFO or type-0
anon_inode (eventfd/epoll/timerfd stat mode 0600, no type
bits) answers S_IFCHR|0600 rdev 1:3 with log line
"fstat fix63 pid= fd= mode= -> chr faked"; readlink
/proc/self/fd pipe:[...]/anon_inode:[...] answers /dev/null
(socket readlinks untouched, allowlist uses getsockname).
Marker `p7-fix63-fifo`, handler fix63. Own source only.

## P7 fix64 PR_CAPBSET_DROP fake (system_server specialization)
Fix63 log: milestone, forkSystemServer really forked
("Forked child process 12409", "System server process 12409
has been created", parent Accepting command socket
connections), child system_server died in
nativeForkSystemServer: prctl(PR_CAPBSET_DROP, 0) EPERM
(com_android_internal_os_Zygote.cpp:706). Cause proven:
prctl untreated in supervisor, respond_continue ran it for
real as untrusted_app without CAP_SETPCAP. Guest
libandroid_runtime SpecializeCommon disasm: PR_SET_KEEPCAPS,
capget, capset (already faked), then PR_CAPBSET_READ(23)/
PR_CAPBSET_DROP(24) loop ending when READ fails, so READ
must stay real. Fix64: preload interposer prctl() in
crash_handler.c fakes DROP only (logs once "prctl
CAPBSET_DROP faked fix64"), everything else raw syscall
167 passthrough; supervisor handle_identity fakes DROP as
defense for direct-syscall callers (logs once "fake prctl
CAPBSET_DROP ... fix64"), other prctl returns 0 there so
caller respond_continues it for real. p7-test P7-KEY grep
fix63->fix64 + CAPBSET. Marker `p7-fix64-capbset`, handler
fix64. Own source only, no guest files in repo.

## P7 fix65 mkdir parents (fs_prepare_dir /mnt/user/0)
Fix64 log: CAPBSET fake worked ("prctl CAPBSET_DROP faked
fix64 cap=0", no FatalError), forkSystemServer forked again
(child 20951, parent Accepting), child died in
MountEmulatedStorage: fs_prepare_dir("/mnt/user/0", 0711,
AID_SHELL, AID_EVERYBODY) mkdir ENOENT (Zygote.cpp:811) --
guest rootfs has no init-created skeleton (/mnt missing).
Disasm libandroid_runtime: PrepareDir /mnt/user/%d, then
BindMount /mnt/user/0 -> /storage (mount already faked fix52;
mode3 PrepareDir /mnt/pass_through/%d 0710 root:media_rw),
fchownat already faked-if-exists, fchmodat real on app-owned
dir, setgroups/setresuid/setresgid/capset already faked in
handle_identity. Fix65 supervisor: mkdirat ENOENT creates
missing parent dirs inside g_rootfs and retries (log once
"mkdir parents fix65"), covering the whole fs_prepare_dir
class (/data/user/0, /data/system, ...); rootfs also seeds
mnt/{user,pass_through,installer,androidwritable},
storage/emulated, data/{user,user_de,system,misc}. p7-test
P7-KEY grep fix65|CAPBSET|fs_prepare|mkdir parents. Marker
`p7-fix65-mkdirparents`, handler fix65. Own source only.

## P7 fix66 setgroups/identity interposers (host seccomp ENOSYS)
Fix65 log: fs_prepare_dir passed (mount /mnt/user/0 ->
/storage faked), forkSystemServer forked again (child
28157, parent Accepting), child died setgroups ENOSYS
gids.size=28 (Zygote.cpp:573). Supervisor already faked
setgroups/setresuid/setresgid/capset in handle_identity,
but ENOSYS proves host untrusted_app seccomp answers
before supervisor notify (same proven pattern as
rt_sigaction(34) fix32, mount fix52) -- so preload
interposers. Guest libandroid_runtime SpecializeCommon
disasm sequence: setgroups -> setresgid ->
set_system_seccomp_filter via prctl(PR_SET_SECCOMP) ->
cpuset (warn only) -> setresuid -> prctl -> setrlimit ->
capset -> selinux_android_setcontext. A real guest
seccomp filter would stack over host+supervisor and errno
syscalls the supervisor must intercept, so PR_SET_SECCOMP
is faked too. Fix66 crash_handler.c interposes
setgroups/getgroups (stores up to 64 gids),
setresgid/setresuid/setgid/setuid/setregid/setreuid/
setfsgid/setfsuid, getuid/geteuid/getgid/getegid/
getresuid/getresgid answering from the fake identity
after a set and raw-syscall passthrough before (keeping
the supervisor uid/gid 0 lie), capset/setrlimit faked,
prctl fakes PR_CAPBSET_DROP and PR_SET_SECCOMP; each
fake logs once with fix66 marker. Supervisor defense:
handle_identity logs "fake identity nr=... fix66" for
direct-syscall callers and fakes prctl(PR_SET_SECCOMP).
Rootfs seeds *_seapp_contexts (plat/system_ext/product/
vendor from super_dump) ahead of selinux setcontext.
p7-test P7-KEY grep fix66|CAPBSET|fs_prepare|mkdir
parents|setgroups|setres|PR_SET_SECCOMP|setcontext|
SystemServer. Marker `p7-fix66-setgroups`, handler
fix66. Own source only, no guest files in repo.

## P7 fix67 set_sched_policy interposers (cgroup profile EPERM)
Fix66 log: identity passed whole (setgroups n=28, setresgid
1000, PR_SET_SECCOMP faked), forkSystemServer forked again
(child 3227, parent Accepting), child died JNI FatalError
Zygote.cpp:768 set_sched_policy(0,-1) EPERM. Cause proven:
set_sched_policy is libprocessgroup (T there, U in guest
libandroid_runtime; not libcutils), policy -1 = SP_DEFAULT
(disasm maps -1 to profile index 0); real call writes the
pid into host cgroup tasks files, supervisor classify()
passes /dev/ paths through to the host, and untrusted_app
cannot write host cgroups. set_cpuset_policy just before it
is skipped only because cpusets_enabled() is false (no
/dev/cgroup_info/cgroup.rc). Fix67 crash_handler.c
interposes set/get_sched_policy + set/get_cpuset_policy,
storing the policy per-process, each fake logging once
with fix67 marker; supervisor defense: fake_file_content
serves empty writable memfds for /dev/{cpuset,cpuctl,
stune,blkio,memcg,freezer}/... direct cgroup writes
(/dev/cgroup_info deliberately not faked). Rest of
SpecializeCommon audited in disasm: setresuid/setrlimit/
capset already faked fix66, prctl warn-only, selinux
setcontext/setcon already virtual (attr/current +
/sys/fs/selinux in supervisor, seapp_contexts seeded
fix66). p7-test P7-KEY grep fix67|set_sched_policy|
set_cpuset_policy|CAPBSET|... Marker
`p7-fix67-schedpolicy`, handler fix67. Own source only,
no guest files in repo.

## P7 fix68 zygote socket connect translation + peercred
Fix67 log: specialization passed whole (set_sched_policy faked
fix67 policy=-1, setresuid 1000), forkSystemServer forked
(child 11889, parent Accepting), child entered system_server
(ProcessState "uses 2M binder buffer") then looped
"ZygoteProcess W Got error connecting to zygote, retrying.
msg= Connection refused" until the 30s timeout (exit=137);
P7-RESULT PASS kept. Proven: guest ZygoteProcess uses
LocalSocketAddress("zygote", RESERVED) (framework dex <init>:
"zygote"/"zygote_secondary"/"usap_pool_primary" all RESERVED),
libcutils socket_local_client_connect builds filesystem path
/dev/socket/zygote ("/dev/socket/" in guest libcutils), and
handle_unix_socket_op already translated that to the abstract
listener the supervisor has held since fix53 -- yet
ECONNREFUSED is the errno for an ABSTRACT name with no
listener (filesystem path with no listener is ENOENT, verified
locally), so the connect never reached the translated
listener: it either arrived as an abstract name (old code
respond_continue into the HOST abstract namespace, where
"zygote" has no listener) or sockaddr read failed (old code
respond_continue onto the HOST /dev/socket/zygote). The fix67
log could not show which: unix lines went to g_log (a file on
device), not stderr. Fix68 supervisor: abstract connect/bind
for known reserved names (zygote, zygote_secondary,
usap_pool_primary/secondary, webview_zygote, logdw/logdwr,
property_service, heapprofd) translated to /dev/socket/<name>
guest listener; sockaddr-read failure answers ECONNREFUSED
instead of leaking to host; every /dev/socket connect/bind
result logged to stderr "unix connect fix68 pid= ... : ok/err"
(capped 60); init-socket listen backlog 8 -> 128; accept on
fd190/191 logged stderr fix68. Next wall anticipated (named,
same identity-lie class): guest zygote ZygoteConnection only
accepts peer uid 0/system, real SO_PEERCRED is the host app
uid, so getsockopt(SO_PEERCRED) now answers ucred
{pid=1,uid=0,gid=0} logged once fix68. Handler logs bumped
fix67 -> fix68, p7-test P7-KEY grep fix68|ZygoteProcess|
unix connect|SO_PEERCRED|accept fix68|... Marker
`p7-fix68-zygotesock`, handler fix68. Own source only, no
guest files in repo.

## P7 fix69 memset self-recursion (fix68 preload toolchain regression)
Fix68 log: rootfs-version=p7-fix68-zygotesock, P3-P6 ok,
unix connect fix68 ok (logdw/property_service), dalvikvm
exit=0, but every app_process attempt (app/zygote/zygote-ss)
died exit=139 in ~1s, bytes=479 (3 sigaction dumps +
"handler installed fix68"), no preload/fork/connect from the
child; P7-RESULT PASS kept. Cause PROVEN in disasm, not the
fix68 supervisor socket code (none of its new paths logged
before the deaths: no SO_PEERCRED, no abstract connect, no
accept): the fix68 preload libskernel-crash.so was rebuilt
with GCC (69792B, .comment GCC 13.3) while fix67 was
clang/LLD (21528B). GCC loop-idiom recognition turned
crash_handler.c's own memset loop into `bl memset@plt` --
itself, since the preload interposes memset guest-wide.
First guest memset after the constructor recursed to stack
overflow; SIGSEGV handler on the exhausted stack could not
dump (hence bytes=479, no registers). Fix67 clang memset is
an inlined vector loop. Fix69: memset stores through a
volatile pointer (defeats idiom recognition on any
toolchain; verified GCC build now emits a real loop too),
preload rebuilt with clang -fno-builtin like fix67, disasm
checked: memset is a byte loop, no self-call, same 31
exports, only memcpy undefined. Supervisor fix68 socket
translation + SO_PEERCRED kept, log markers bumped to
fix69. p7-test P7-KEY grep fix69|... Marker
`p7-fix69-memset`, handler fix69. Own source only, no guest
files in repo.

## P7 fix70 zygote_secondary connect alias
Fix69 log: memset regression gone, preload/fork back,
specialization faked fix69, system_server child entered,
parent Accepting, but child connected to
/dev/socket/zygote_secondary -> ECONNREFUSED, loop until
30s timeout; no primary connect; P7-RESULT PASS. Cause
PROVEN in guest framework dex: guest is zygote64_32
(ro.zygote=zygote64_32, abilist32 non-empty);
ZygoteInit.handleSystemServerProcess in the child calls
hasSecondZygote(abiList64) -- ro.product.cpu.abilist
(arm64-v8a,armeabi-v7a,armeabi) != "arm64-v8a" -> true --
then waitForSecondaryZygote("zygote") ->
ZygoteProcess.waitForConnectionToZygote("zygote_secondary").
Correct guest behavior; there is simply no secondary
(32-bit) zygote here, only the primary on the fix53 init
socket. Fix70 supervisor: secondary CONNECTS aliased to
the primary listener (zygote_secondary -> zygote,
usap_pool_secondary -> usap_pool_primary), logged
"(alias fix70)"; bind NOT aliased (a real secondary
binding its own name must not collide with the primary).
Parent zygote accepts; fix68 SO_PEERCRED fake unchanged.
Preload only log bump, rebuilt clang -fno-builtin
(fix69 lesson), memset disasm = byte loop, no self-call,
exports identical. p7-test P7-KEY fix70. Marker
`p7-fix70-zygotealias`, handler fix70. Own source only,
no guest files in repo.

## P7 fix71 SO_PEERCRED uid=1000 + 64-only guest props
Fix70 log: alias worked (connect zygote_secondary -> zygote
ok alias fix70, accept fix70 fd190, SO_PEERCRED faked fix70
uid=0), system_server child entered (ProcessState 2M binder),
but parent zygote died: ZygoteSecurityException "Only system
UID is allowed to connect to Zygote" at
ZygoteConnection.<init>:97. Criterion PROVEN by that log:
fake uid=0 was read and still rejected -- only uid==1000
(SYSTEM_UID) passes, root does not. Fix71 supervisor answers
SO_PEERCRED {pid=1, uid=1000, gid=1000}. Second front, per
Mason's reminder that the Edge 70 host is 64-bit only: guest
props forced 64-only in props_init (ro.zygote=zygote64,
ro.product.cpu.abilist=arm64-v8a, abilist32 empty,
abilist64=arm64-v8a, canonical + system/vendor/odm/product/
system_ext variants), logged "64-only props fix71", so
hasSecondZygote=false and system_server no longer waits for
a secondary; fix70 secondary connect alias kept as defense.
Preload only log bump, rebuilt clang -fno-builtin (fix69
lesson), memset disasm = byte loop, no self-call, SONAME ok.
Supervisor musl recompiled, no glibc. p7-test P7-KEY fix71
(+64-only, ZygoteSecurityException). Marker
`p7-fix71-64only`, handler fix71. Own source only, no guest
files in repo.

## P7 fix72 system_server death capture + real timeout
Fix71 log: 64-only props ok, no zygote_secondary connect, no
ZygoteSecurityException, fork child 18026, specialization
faked, child entered (ProcessState 2M binder tid 18044), then
exit137 only 4s after P7-TRY (30s timeout claimed). Cause
PROVEN from logs fix67-71: zygote-ss exits 137 in 3-4s in
EVERY run -- it is not the toybox timeout, supervisor watchdog
(120s) or leftover kill. Child aborts ~1s after ProcessState
(crash dump tail: pc-off 0x450b0 = guest libc abort+0xa8,
same every run; binder proc-died child before exit) and the
parent zygote exits with its system_server. Abort reason was
invisible: P7-KEY tail-60 was full of preload spam, tail-45
snip cut sig/reason, and SystemServer bootstrap INFO guestlog
was not mirrored to stderr (only W/E/F + HAL tags). Fix72:
p7-test zygote-ss timeout 90s real (app 10s, zygote 15s),
MainActivity P7 supervisor budget 120->240s, watchdog
140->260s; P7-KEY excludes preload/nativeloader spam, keeps
SKERNEL-CRASH sig/fault/pc/lr/map and SystemServer/
SystemServiceManager/Installer/installd/ActivityManager/
PackageManager/PowerManager/DisplayManager/Watchdog/
boot_progress/AndroidRuntime/Abort message lines, tail 80
(filter tested on synthetic capture); supervisor logdw sink
mirrors those bootstrap tags at INFO to stderr; MainActivity
DIAG guestlog quota includes them. Preload clang -fno-builtin
(fix69 lesson), memset disasm byte loop, 31 exports.
Supervisor musl recompiled, no glibc. Marker
`p7-fix72-sstimeout`, handler fix72. Own source only.

## P7 fix73 binder mmap slot 1MB -> 4MB (system_server 2M)
Fix72 log named the abort: system_server child 30738 tid
30745 "system_server uses 2M binder buffer" then ProcessState F
"Binder driver '/dev/binder' could not be opened. Terminating:
Using /dev/binder failed: unable to mmap transaction memory."
-> SIGABRT sig=6 pc-off 0x450b0. Cause PROVEN in supervisor
code: fake binder mmap answered from per-domain slots of
BINDER_MMAP_SIZE=1MB and any mmap over the slot got -EINVAL.
Normal processes ask ~1M-8K and fit (binder_test,
servicemanager, zygote parent all passed); system_server asks
~2M-8K, over the slot, every run. Fix73: BINDER_MMAP_SIZE
4MB (pre-fork mapping arena 4MB + 3 domains*4MB = 16MB VA
COW, untouched pages free), binder mmap success/over-slot now
logged to stderr "binder mmap fix73 pid= domain bytes ok"
(capped 20) so the 2M mmap is visible in the device log.
No per-process buffer needed: parcels travel as arena
pointers, the slot VA is never dereferenced by libbinder.
Preload log bump only, clang -fno-builtin (fix69 lesson),
memset disasm byte loop, 31 exports identical. Supervisor
musl recompiled, no glibc. p7-test P7-KEY fix73. Marker
`p7-fix73-bindermmap`, handler fix73. Own source only.

## P7 fix74 SystemServiceRegistry APEX initializer jars
MILESTONE fix73 log: binder mmap 2088960 ok, no ProcessState
F, child 4213 "SystemServer I Entered the Android system
server!", SYSTEM_SERVER_START, BOOT_PROGRESS_SYSTEM_RUN.
Then main thread FATAL: SystemServiceRegistry failed
initialization, NoClassDefFoundError boot class loader, no
stack trace. Cause PROVEN by dex scan (python, defined-class
index of every BOOTCLASSPATH jar vs type/field/method refs
in SystemServiceRegistry.<clinit>): exactly two referenced
classes are defined in NO boot jar --
android.uwb.UwbFrameworkInitializer and
com.samsung.android.shell.ShellFrameworkInitializer. Both
live in APEX javalib jars absent from rootfs:
framework-uwb.jar (com.android.uwb.capex payload, ext4,
debugfs dump) and framework-samsung-shell.jar
(com.samsung.android.shell.apex payload, EROFS,
fsck.erofs --extract). Real device gets them via APEX
bootclasspath fragments; our hand-built BOOTCLASSPATH did
not. Fix74 adds both jars to rootfs + BOOTCLASSPATH.
Anticipation (named, not proven): also added the real
systemserverclasspath.pb jars missing from rootfs
(com.android.location.provider, knoxanalyticssdk, mcfsdk,
uibc_java, semwifi-service, ssrm; services.jar already in)
to rootfs + BOOTCLASSPATH, same pattern as services.jar
fix18, since bootstrap services may reference them and
there is no systemserver classloader here. Initializers'
own clinit refs and SystemServer clinit refs all resolve
against the new classpath (dex scan). Preload log bump,
clang -fno-builtin (fix69 lesson), memset disasm byte
loop no self-call, 31 exports. Supervisor musl recompiled
353504B, no glibc. p7-test P7-KEY fix74. Marker
`p7-fix74-ssregistry`, handler fix74, rootfs 823 entries.
Own source only, no guest jars in repo.

## P7 fix75 rootfs tar prefix repack (fix74 packaging regression)
Device log fix74: P4A-EXTRACT-FAIL rootfs prefix missing
in tar, p3-p6-test exists=false, rootfs-version unreadable,
everything FAIL -- the fix74 rootfs tar was packed from
inside rootfs/ (entries ./product/...), losing the rootfs/
prefix the MainActivity extractor expects (same lesson as
fix2). Proven by listing assets/rootfs-p5.tar.gz in both
APKs: fix73 first entry rootfs, 815 entries; fix74 first
entry ., ./product, 823 entries, no
rootfs/system/etc/skernel-rootfs-version. Fix75 repacks
the same fix74 rootfs (823 entries, APEX initializer jars
included) with the rootfs/ prefix, marker
p7-fix75-tarprefix, log bump fix75 only. Preload clang
-fno-builtin (fix69 lesson), memset disasm byte loop no
self-call, 31 exports identical to fix74. Supervisor musl
recompiled, no glibc. Verified before delivery: tar
listing prefix/marker/p7-test/new jars, local extraction
simulation into a clean dir (rootfs/system/etc/
skernel-rootfs-version + p*-test present). Own source
only, no guest jars in repo.

## P7 fix76 system fonts seed (Typeface weight)
Device log fix75: extraction ok, Entered the Android
system server, InitBeforeStartServices complete 1510ms,
NCDFE SystemServiceRegistry gone. New wall in
SystemServer.run:1264 Typeface.loadPreinstalledSystemFontMap
-> SystemFonts.buildSystemFallback -> FontFamily$Builder ->
Font.getStyle -> FontStyle IllegalArgumentException
"weight value must be [1,1000]" FATAL. Cause proven:
rootfs had the full guest /system/etc/fonts.xml (70KB,
identical to super_dump) but only 4 files in /system/fonts
(DroidSans, DroidSansMono, Roboto-Regular,
RobotoStatic-Regular); families referencing missing font
files get weight 0 from native Minikin. Fix76 seeds all
110 font files referenced by fonts.xml from super_dump
system/fonts (43,050,720B; 113 files total in dir incl.
preexisting extras; no product/system_ext/vendor fonts.xml
exists in guest). Marker p7-fix76-fonts, log bump fix76,
P7-KEY +Typeface/FontConfig tags. Preload clang
-fno-builtin (fix69 lesson), memset disasm byte loop no
self-call, exports identical. Supervisor musl recompiled
353504B, no glibc. Packaging: rootfs tar 172,706,210B
(932 entries, rootfs/ prefix) exceeds aapt2 asset write
("Invalid entry name"), so APK built via build.sh with
placeholder asset, real tar injected stored via zip, then
zipalign -p + apksigner same debug cert. Verified: tar
listing prefix/marker/fonts/p7-test in final APK,
extraction simulation clean dir, zipalign -c ok, v2/v3
sign, resources.arsc stored. Own source only, no guest
fonts in repo.

## P7 fix77 hwui stub Font packed style (Typeface weight)
Device log fix76: fonts seeded (113 files) but same FATAL
FontStyle "weight value must be [1,1000]" in
Typeface.loadPreinstalledSystemFontMap -> SystemFonts
buildSystemFallback -> Font.getStyle. Seeding could not help:
cause proven in guest framework dex + stub table. Font.getStyle
calls native Font.nGetPackedStyle and unpacks weight =
packed & 0xFFFF, italic = bit16 (FontFileUtil.unpackWeight/
unpackItalic bytecode). libhwui is our dummy stub (fix43) and
nGetPackedStyle was generic ret_zero, so every Font weighed 0.
Java side already computes real weight/slant in
Font$Builder.build (analyzeStyle + setWeight) and passes them to
nBuild(builder, buffer, path, locale, weight, slant, ttcIndex).
Fix77: stub Font$Builder.nBuild/nClone stash packed style
(weight | slant<<16) in the dummy object, nGetPackedStyle
returns it, nCloneFont copies it; gen_hwui_stub.py special-cases
the names so regeneration keeps this. A fixed 400 would collide
in FontFamily$Builder.addFont duplicate-style check (sans-serif
18 weight/slant combos). Marker p7-fix77-packedstyle, log bump
fix77. Preload clang -fno-builtin, memset disasm byte loop no
self-call, 31 exports. Supervisor musl 353504B, no glibc.
Packaging as fix76 (tar 172MB, placeholder + stored injection,
zipalign/apksigner same cert); verified tar listing in final
APK (932 entries, rootfs/ prefix, marker, fonts, p7-test) and
extraction simulation. Own source only, no guest fonts in repo.

## P7 fix78 hwui stub Font buffer round-trip (Typeface referent)
Device log fix77: weight resolved, Entered the Android
system server, InitBeforeStartServices complete, new FATAL
in same Typeface.loadPreinstalledSystemFontMap:
IllegalArgumentException "referent is null" at
NativeAllocationRegistry.registerNativeAllocation <-
Font.getBuffer(Font.java:554) <- Font.toString <-
FontFamily$Builder.addFont:105 (duplicate-style log path)
<- SystemFonts.createFontFamily. Cause proven in guest dex:
Font.getBuffer calls native Font.nNewByteBuffer(mNativePtr)
and registers the result as referent; stub table had generic
ret_null. Fix78: Font$Builder.nBuild keeps a JNI global ref
to the real mmap'ed ByteBuffer Java passed in (slot 3 of the
dummy object; local ref would die with the JNI frame),
nClone/nCloneFont copy it, nNewByteBuffer returns a fresh
local ref (fallback: non-null direct buffer). Dummy arena
1MB->8MB and slots zeroed: arena wrapped at 4096 objects,
overwriting live Font packed-style/buffer slots (likely why
a duplicate style reached addFont at all). gen_hwui_stub.py
special-cases Font nNewByteBuffer and Font$Builder
nBuild/nClone by class+name. Neighbors audited: nGetAxisCount
0 (empty axes), nGetFontPath/nGetLocaleList empty string,
FontFamily$Builder nBuild dummy (registry referent is the
FontFamily object itself), Typeface natives dummy/empty --
none null-object. Marker p7-fix78-fontbuffer, log bump
fix78. Preload clang -fno-builtin, memset disasm byte loop
no self-call, exports identical; hwui stub exports identical,
SONAME libhwui.so. Supervisor musl 353504B, no glibc.
Packaging as fix76/77 (tar 172MB rootfs/ prefix, placeholder
+ stored injection, zipalign/apksigner same cert); verified
tar listing in final APK (932 entries, marker, fonts,
p7-test) and extraction simulation. Own source only.

fix79 (font axes/path + arena aliasing): device log fix78
referent resolved, Entered system server,
InitBeforeStartServices ok, new FATAL same
Typeface.loadPreinstalledSystemFontMap:
IllegalArgumentException "Font {path=null,
style=weight=400/slant=0, axes=, buffer=Roboto-Regular
cap=2371712} has already been added" at
FontFamily$Builder.addFont:105 <- SystemFonts
.createFontFamily <- appendNamedFamilyList. Dex-proven
identifier: FontFamily$Builder.makeStyleIdentifier is ONLY
weight | slant<<16 -- axes/path/sourceId do NOT compose it,
so storing axes alone cannot change addFont. Guest
fonts.xml audited: NO named family has duplicate
weight/slant (sans-serif and sans-serif-condensed are 18
unique combos each of variable Roboto-Regular, differing
by wdth 100 vs 75; buffer cap matches Roboto-Regular.ttf).
Duplicate therefore stub-side: nAddAxis was ret_void and
nGetAxisCount ret_zero (axes= empty), nGetFontPath empty
(path=null), nGetSourceId always 0, and the dummy arena
wrap was broken -- past 8MB/256B=32768 objects dummy_off
kept growing and every later dummy_obj returned arena+0,
so all native dummies aliased one object and overwrote
each other's vtable/refcount/packed-style/buffer slots.
Fix79: arena 8MB->64MB BSS, wrap by modulo so slots keep
rotating; Font$Builder.nInitBuilder returns a dummy
builder, nAddAxis records (tag,value) pairs, nBuild copies
axes + path/locale global refs + ttcIndex + unique
sourceId into the Font dummy (slots 4-8, axes 9..24);
nGetAxisCount/nGetAxisInfo (long tag<<32|floatbits,
dex-proven in Font.getAxes), nGetFontPath, nGetLocaleList,
nGetIndex, nGetSourceId answer stored values; nClone
copies them (builder axes win), nCloneFont copies all.
Packed style fix77 and buffer global fix78 untouched.
First 48 nBuild log weight/slant/axes/dummy_off/path
(skernel-hwui, in P7-KEY grep) so any repeat duplicate
names the family and whether weights arrive distinct.
gen_hwui_stub.py special-cases Font/Font$Builder by
class+name. Marker p7-fix79-fontaxes, log bump fix79.
Preload clang -fno-builtin, memset byte loop no self-call,
exports identical; hwui stub exports identical, SONAME
libhwui.so, no undefined. Supervisor musl, no glibc.
Packaging as fix76-78 (tar rootfs/ prefix 932 entries,
placeholder + stored injection, zipalign/apksigner same
cert 2e75d2f5); verified tar listing inside final APK by
stream (marker, p7-test fix79, libhwui nBuild log, crash
handler fix79, Roboto) -- /tmp was full, no file
extraction sim this round. Own source only.

fix80 (font identity offset-encoded + axes side table):
device log fix79 (log40_9_gmew): duplicate repeated, now
path=/system/fonts/Roboto-Regular.ttf weight=400 slant=0
axes= empty. P7-KEY tail-80 grep keeps LATER lines, yet only
nBuild #0 weight=100 axes=0 and #1 weight=200 axes=0 appear
before the FATAL -- so only two builds ran; the second
addFont already collided at 400/0. Dex-proven flow (guest
framework.jar, custom dex parser): SystemFonts
.createFontFamily sets weight/slant/ttcIndex from
FontConfig$Font style + setFontVariationSettings(String)
(FontListParser builds the string from <axis> tags via
FontVariationAxis.toFontVariationSettings); Font$Builder
.build() skips analyzeStyle when weight/slant set (analyze
only fills unset -1 from wght/ital axes, else defaults
400/0), clamps weight [1,1000], nInitBuilder()J, per axis
nAddAxis(JIF)V (builder, OpenType tag, float value), then
nBuild(J,ByteBuffer,String,String,I,Z,I)J (builder, buffer,
path, locale, weight, slant bool, ttcIndex) or
nClone(JJIZI)J. Font.getStyle unpacks nGetPackedStyle
(weight low16, italic bit16); getAxes reads nGetAxisCount +
nGetAxisInfo long tag<<32|floatbits; getBuffer first
replaces mNativePtr via nCloneFont. Guest fonts.xml
sans-serif in order: Roboto-Regular 100,200,...,900 normal
(axes ital=0,wdth=100,wght=<weight>) then same italic
(ital=1) -- 18 unique weight/slant, NO two 400/0 entries
(sans-serif-condensed same with wdth=75); identifier
weight|slant<<16 cannot collide on a real device, and
analyzeStyle derives nothing here since weight/slant are
explicit. Conclusion: arena slot storage does not read back
in guest for slot2 (packed) / slot8 (axis count), while
slot3 buffer + slot4 path did read back in the same
toString; host test of the same C logic passes, so the
failure is guest-integration-side, exact mechanism still
unproven. Fix80 stops depending on slot readback: Font
objects allocate in a dedicated arena band (16MB..48MB)
whose offset encodes packed style (index=(slant?1000:0)+
weight-1, 64 slots/style; generic dummies rotate only in
low 16MB and can never zero the font band);
nGetPackedStyle decodes offset first, slot2 second, 400
last. Axes go to a side table keyed by builder/font offset
(mirrored on copy), consulted by nBuild copy /
nGetAxisCount / nGetAxisInfo whenever slot8 reads 0.
Diagnostics: nInitBuilder (24), nAddAxis (72, tag/valbits/
slot vs side count), nBuild (96, builder/font offsets,
slot2), nGetPackedStyle (96, slot2 vs decoded vs ret) --
all skernel-hwui fix80; p7-test P7-KEY tail 80->160 so the
whole first family sequence fits. Host test: 18 combos
pass packed+axes even with slot2/slot8 forcibly zeroed.
Packed style fix77 / buffer global fix78 preserved; clone
paths allocate offset-encoded too. Marker
p7-fix80-fontidentity, log bump fix80. Preload clang
-fno-builtin -mno-outline-atomics, memset byte loop no
self-call, exports identical (31); hwui stub exports
identical (35), SONAME libhwui.so, no undefined.
Supervisor clang aarch64-linux-musl sysroot static-pie,
no glibc. Packaging as fix76-79 (tar rootfs/ prefix,
placeholder + stored injection, zipalign/apksigner same
cert). Own source only.

## fix81: @CriticalNative arg convention (font stub)
Device log fix80 diagnostic proved the offset: nInitBuilder
builder_off=186112 and nBuild builder_off/weight/path all
correct, but nAddAxis builder_off/tag empty (negative; log_int
did not print negatives) with float values correct, and
nGetPackedStyle font_off/decoded empty/0, ret=-1 (fallback bug:
slot2=-1 passed the nonzero test) -> weight FATAL on first
font. Dex annotation audit (framework.jar): Font$Builder
.nAddAxis, Font.nCloneFont/nGetAxisCount/nGetAxisInfo/
nGetIndex/nGetPackedStyle/nGetSourceId are @CriticalNative --
called with NO JNIEnv/clazz, only the declared Java args.
nBuild/nInitBuilder are plain JNI (env/clazz), nClone/
nNewByteBuffer/nGetFontPath/nGetLocaleList are @FastNative
(env/clazz present). The stub special-cases assumed env/clazz
everywhere, so CriticalNative methods read builder/font ptr
from the tag/clazz slot. Fix: CriticalNative signatures drop
env/clazz (nAddAxis(builder,tag,value), nGetPackedStyle(ptr),
nCloneFont(ptr), nGetAxisCount/Info, nGetIndex,
nGetSourceId); log_int prints negatives; packed fallback
requires slot2>0. Offset-encoded identity (fix80) kept as
defense. Host test (qemu-aarch64, real JNI convention:
normal/FastNative with env+clazz, CriticalNative without):
18 weight/slant combos pass packed style, axis count/tag/
value, buffer identity, clone. Marker
p7-fix81-criticalnative, log bump fix81. Preload clang
-fno-builtin -mno-outline-atomics, memset byte loop no
self-call, exports identical (31); hwui stub exports
identical (35), SONAME libhwui.so, no undefined. Supervisor
musl 353504B, no glibc. Packaging as fix76-80 (tar rootfs/
prefix 932 entries, placeholder + stored injection,
zipalign/apksigner same cert, extraction simulation ok).
Own source only.

## fix82: systemserverclasspath service jars (ArtModule NCDFE)
Device log fix81: Typeface passed (96 fonts, packed styles
correct), InitBeforeStartServices complete,
startBootstrapServices began, first service
ArtModuleServiceInitializer died in 2ms NCDFE boot class
loader ("Failure starting system services"). Dex scan proved
Lcom/android/server/art/ArtModuleServiceInitializer; is
defined only in /apex/com.android.art/javalib/service-art.jar
(already in rootfs, MD5 = ART APEX payload copy) which was
not in the hand-built BOOTCLASSPATH. Audit of next bootstrap
services (SystemServer, pm/Installer, PackageManagerService,
DisplayManagerService, PowerManagerService,
ActivityTaskManagerService$Lifecycle) found one more missing
ref: Lcom/android/permission/persistence/
RuntimePermissionsPersistence; defined in service-permission.jar
(permission APEX systemserverclasspath fragment). Anticipation
(named, grounded in guest APEX etc/classpaths/
systemserverclasspath.pb fragments): extracted all 17
service-*.jar systemserverclasspath jars from guest APEX
payloads (art, permission, statsd, connectivity, wifi,
bluetooth, appsearch, scheduling, configinfrastructure,
devicelock, healthfitness, media-s, adservices, sdksandbox,
ondevicepersonalization, rkp, lifeguard; 9.8MB total) into
rootfs system/framework + BOOTCLASSPATH, mirroring the real
systemserver classloader contents so bootstrap does not cost
one round per jar. Marker p7-fix82-servicejars, log bump
fix82. Preload clang -fno-builtin -mno-outline-atomics,
memset byte loop no self-call, exports identical (31);
hwui stub exports identical (35), SONAME, no undefined;
supervisor musl 353504B, no glibc. Packaging as fix76-81
(tar rootfs/ prefix 949 entries, placeholder + stored
injection, zipalign/apksigner same cert, tar listing inside
final APK + extraction simulation ok). Own source only;
no guest jars in repo.

## fix83: task profile setters interposed (setThreadGroup)
Device log fix82: ArtModuleServiceInitializer passed (0ms),
StartWatchdog, then android.ui thread died FATAL
SecurityException "No permission to modify given thread" at
Process.setThreadGroup (UiThread.java:47), preceded by
libprocessgroup "Failed to find SCHED_SP_TOP_APP task
profile". Chain (guest dynsyms/strings): Process.setThreadGroup
JNI in libandroid_runtime.so calls libprocessgroup
SetTaskProfiles(tid, initializer_list<string_view>, bool)
with profile name from get_sched_policy_profile_name();
rootfs has no /system/etc/task_profiles.json/cgroups.json
(guest etc has both, never seeded), so TaskProfiles loads
empty, SetTaskProfiles returns false, JNI throws. Seeding
the JSONs would make real code write host cgroup tasks
files (supervisor memfd covers /dev/cpuset et al., fix67)
but also flips cpusets_enabled()/controller probing; guest
cgroups are virtual, so interpose the profile setters in
the preload like fix67 sched policy, return true, touch
nothing: SetTaskProfiles + initializer_list/span C++
overloads, SetProcessProfiles + Cached + list/span
overloads, SetUserProfiles (all bool; referenced by
libandroid_runtime/libbinder/libinputflinger_base/
libartpalette-system). createProcessGroup/killProcessGroup/
sendSignalToProcessGroup keep real semantics (AMS kill
path). Marker p7-fix83-threadgroup, log bump fix83.
Preload clang -fno-builtin -mno-outline-atomics, memset
byte loop no self-call, exports 31->39; hwui stub 35
exports/SONAME/no undefined; supervisor musl 353504B, no
glibc. Packaging as fix76-82 (tar rootfs/ prefix 949
entries, placeholder + stored injection, zipalign,
apksigner same cert, resources.arsc stored, tar listing
inside final APK + extraction simulation ok). Own source
only.

## fix84: virtual apexservice (PlatformCompat waitForService)
Device log fix83: Watchdog/UiThread passed, ReadingSystemConfig
ok, then PlatformCompat main thread stuck in
ServiceManager.waitForService("apexservice") ("Waited one second
for apexservice" x19 until the 90s timeout, exit137; stats gave
up NULL on a binder thread). Chain proven in guest dex:
PlatformCompat.<init> -> CompatConfig.create ->
ApexManager.getInstance().getActiveApexInfos() ->
ApexManagerImpl.waitForApexService() =
ServiceManager.waitForService("apexservice") +
IApexService.Stub.asInterface, then
IApexService.getActivePackages() (Stub$Proxy code 7;
getAllPackages=8, getSessions=4, markBootCompleted=23).
CompatConfig iterates ActiveApexInfo.apexDirectory
(/apex/<moduleName>, derived in ActiveApexInfo(ApexInfo) ctor,
not modulePath) + etc/compatconfig. No apexd guest exists.
Options weighed: real apexd needs loop mounts + /data/apex state
(not available, heavy); guest Java stub process needs a
zygote-less app_process registering before system_server (race,
extra moving part); preload/JNI interpose cannot fake a binder
service lookup. Chosen: supervisor virtual service like
SurfaceFlinger (VIRT_APEX), registered as "apexservice" in the
supervisor registry and intercepted on get/checkService even if
a real servicemanager claims handle 0. getActivePackages/
getAllPackages reply exception=0 + typed array of the 4 APEX
dirs really in rootfs (com.android.art/i18n hasClassPathJars=1,
runtime/tzdata=0; modulePath=preinstalledModulePath=/apex/<name>,
isFactory=isActive=1, versionCode=1) in exact
ApexInfo.readFromParcel shape (i32 totalSize, 3 Strings, i64,
String, 4xi32; per-element typed marker). Empty list would
unblock CompatConfig but lie about com.android.art that
PackageManager later expects active. getSessions -> empty
array; other codes exception-only ok reply + log.
Anticipation audit: Installer.connect() is non-blocking
(getService("installd") + 1s retry on BackgroundThread; absent
installd keeps the placeholder createAppData path, so faking
installd now would remove that safety), stats absent is handled
(NULL). Next likely walls: PackageManagerService scan /
Installer latch on first real installd use, vold (mount),
netd. The fix83 SIGSEGV (pc in anon .bss arena, lr memfd
skernel-lib) did not kill the process (main kept waiting,
exit137 timeout) -- secondary/unproven, watch next log.
Marker p7-fix84-apexservice, log bump fix84. Supervisor clang
aarch64-linux-musl sysroot static-pie 356064B, no glibc;
preload clang -fno-builtin -mno-outline-atomics, memset byte
loop no self-call, exports 39; hwui stub unchanged.
Packaging as fix76-83 (tar rootfs/ prefix 949 entries,
placeholder + stored injection, zipalign, apksigner same cert,
resources.arsc stored, tar listing inside final APK +
extraction simulation ok). Own source only.

## fix85: binder node identity is ptr+cookie (AMS platform_compat)
Device log fix84: PlatformCompat passed (virtual apex ok),
FileIntegrity/Installer/DeviceIdentifiers/UriGrants/PowerStats/
IStats/Memtrack/AccessChecking started, StartActivityManager
(ATMS + AMS Lifecycle), "ActivityManager Memory class: 256",
then SIGSEGV main thread fault=-24 pc-off=0x1ebb0 lr=pc-0x3c in
/memfd:skernel-lib. Map exec segment offset 0x5f000 size 0x65000
identifies guest libbinder.so uniquely in rootfs; file offset
0x7dbb0 is Parcel::unflattenBinder+0xc8: flat_binder_object type
BINDER (0x73622a85), cookie=[obj+16], ldur x8,[vtable-24] with
vtable word *cookie==0. AMS ctor (services.jar dex) first binder
read after Memory class is ServiceManager.getService(
"platform_compat") cast to local PlatformCompat (registered by
SystemServer.startBootstrapServices via addService). So the
supervisor returned the local binder with a stale cookie:
bnode_get matched nodes on (owner,domain,ptr) only, ptr being
the IBinder weakrefs address; nodes only die with their owner,
so allocator reuse of a dead binder's weakrefs address for a new
object resurrected the old node/cookie (freed, vtable zeroed).
Fix: bnode_get matches ptr+cookie; ptr match with different
cookie logs "node ptr reuse fix85" and creates a fresh node (old
handles keep old id). Diagnostics: registry add/getService and
HANDLE->BINDER back-to-owner conversions log node/owner/ptr/
cookie to stderr. Same class covers later own-service lookups
(PackageManagerService platform_compat cast, publishBinderService
+ getService pairs in Power/Display bootstrap). Marker
p7-fix85-nodecookie, log bump fix85. Supervisor musl static-pie
354528B no glibc; preload clang -fno-builtin -mno-outline-atomics,
memset byte loop no self-call, 39 exports. Packaging as fix76-84
(tar rootfs/ prefix 949 entries, placeholder + stored injection,
zipalign ok, v2/v3 same cert, resources.arsc stored, tar listing
inside final APK + extraction simulation ok). Own source only.

## fix86: supervisor registry holds a strong+weak ref (AMS platform_compat)
Device log fix85: SAME crash pc-off=0x1ebb0 fault -24 after
"Memory class: 256", and NO "node ptr reuse" -- fix85 reuse
hypothesis dead. Sequence: addService(platform_compat) node=7,
checkService(platform_compat) same node/ptr, crash; no
"handle back to owner" because the checkService reply is built
by the supervisor registry itself (parcel_wr_binder owner==to
-> BINDER_TYPE_BINDER ptr/cookie + stability 12), not by parcel
transform. Conversion proven correct: guest libbinder
flattenBinder writes binder=getWeakRefs() at flat+8,
cookie=BBinder* at flat+16 (disasm 0x7d7a8 stp), unflattenBinder
reads cookie at flat+16, cbz null handled, then ldur
[vtable-24] with *cookie=0. So the cookie object was dead, not
mis-captured. Cause: the registry stored only the node id and
never queued BR_INCREFS/BR_ACQUIRE to the owner -- the only
acquire source was bhandle_for (first peer handle), which an
own-process checkService never creates. Real servicemanager's
handle makes the kernel acquire the node at addService.
SystemServer has no PlatformCompat field (services.jar dex:
33 instance fields, none compat; AMS has mPlatformCompat,
assigned from the crashing getService cast), so after
addService the Java Binder's only ref was a dead local;
precise GC collected it, JavaBinder destroyed, vtable zeroed.
Fix: bnode_registry_acquire/release -- registry holds
strong+weak ref per stored node (addService incl. replace,
registerForNotifications callback; released on
tryUnregisterService, replace, unregisterForNotifications,
which also now actually removes the callback). Totals include
the registry ref so BR_RELEASE/BR_DECREFS queue only when
holders and registry are both done. Acquire cmds deliver
before the addService reply (cmds collect before txn in the
same BR stream), so libbinder incStrongs before transact
returns. Virtual owner-0 nodes skipped. Diagnostics log
node/owner/refs/cookie_nonzero/ptr_eq_cookie, no raw cookie.
Regression in binder_test (same-process addService ->
BR_INCREFS+BR_ACQUIRE, checkService -> local BINDER ptr/cookie
verbatim, tryUnregisterService -> BR_RELEASE+BR_DECREFS;
also fixed stale resumed-registry count 4->5 after fix84
apexservice). Host x86_64 supervisor + binder_test: before
fix increfs +0/acquire +0 reproduced, after fix
BINDER_TEST PASSED (36 ok). Marker p7-fix86-registryref, log
bump fix86. Supervisor musl static-pie 355840B no glibc;
preload clang -fno-builtin -mno-outline-atomics, memset byte
loop no self-call in disasm, exports 39 identical, no
DT_NEEDED. Packaging as fix76-85 (tar rootfs/ prefix 949
entries, placeholder + stored injection, zipalign ok, v2/v3
same cert, resources.arsc stored, tar listing inside final
APK + extraction simulation ok). Own source only.

## fix87: supervisor-emulated pread64 for .apk fds (PowerProfile)
Device log fix86: AMS advanced (StartActivityManager 3297ms,
registry acquire working) and died in AMS ctor:
BatteryStatsService -> PowerProfile -> Resources.getXml(
0x1170079) NotFoundException File res/xml/power_profile.xml,
AssetManager.nativeOpenXmlAsset, preceded by ziparchive
"failed to read at offset 41045227" / "failed reading lfh
name". Proven: 41045227 is exactly that entry's local-header
offset in guest framework-res.apk; rootfs copy is
byte-identical to super_dump (md5 65f442bf..., 42772693B,
9366 entries, res/xml/power_profile.xml 6508B deflated) and
rootfs has no vendor/product overlay dirs, no
/data/resource-cache idmaps, so no RRO/idmap seeding was the
missing piece -- the AssetManager zip fd read itself failed
(arsc is mmap'd so the ID resolved to the path; xml assets
need pread; dead fd after forkSystemServer specialization
is the prime suspect, errno unproven until this log).
Fix: supervisor intercepts pread64 for fds whose record orig
path ends .apk, emulates via pidfd_getfd+pread, logs
fd/path/off/count/result/errno, and on failure serves from
the rootfs file named by the record (resurrect=1). Fd records
keep orig guest path across tombstone (path still answers
/dev/null to readlink); record table evicts tombstones when
full instead of silently dropping new records. Same class
covers later framework-res xml/raw reads (Power/Display/
PackageManager config xmls). Marker p7-fix87-powerprofile,
log bump fix87. Supervisor musl static-pie 356648B no glibc;
preload clang -fno-builtin -mno-outline-atomics, memset byte
loop no self-call in disasm, 39 exports. Packaging as
fix76-86 (tar rootfs/ prefix 949 entries, placeholder +
stored injection, zipalign ok, v2/v3 same cert,
resources.arsc stored, tar listing inside final APK +
extraction check ok). Own source only.

## fix88: fd record table capacity, tombstones never evicted
Device log fix87: REGRESSION -- zygote-ss aborted in the zygote
parent inside nativeForkSystemServer (exit 134, never entered
system_server); app-crash binder ENOTTY was pre-existing (same
in fix86 log). No "pread fix87" line in the log: the pread
emulation never fired, so it was not the regression. Cause:
MAX_TRACEE_FDS was 64 and zygote preload opens 68+ bootclasspath
jars plus libs, closes leaving tombstone records; fix87 evicted
tombstones when the table filled. Tombstones are load-bearing
(fix59): forkSystemServer's FileDescriptorInfo scan fstats stale
fdsan fds, and only the tombstone record makes fstat/readlink
answer /dev/null instead of EBADF -> "Unable to stat" abort.
Fix86 dropped new records when full and preserved tombstones,
which is why it reached AMS. Fix: capacity 64 -> 320, record
paths shrunk to 384B (orig only stored for .apk), tombstones
never evicted; a binder/selinux record is never dropped (dropped
binder record -> ioctl CONTINUE -> ENOTTY "Inappropriate ioctl
for device" on the eventfd) -- make room by evicting a plain
NORMAL record, and log once if a NORMAL record is ever dropped.
Pread emulation narrowed to framework-res.apk only (the only
proven case, PowerProfile) with capped stderr logging, keeping
the resurrect-from-rootfs path. Marker p7-fix88-fdrecords, log
bump fix88. Host regression: x86_64 supervisor + binder_test
BINDER_TEST PASSED (36 ok). Supervisor musl static-pie 357000B
no glibc; preload clang -fno-builtin -mno-outline-atomics,
memset byte loop no self-call in disasm, 39 exports identical
to fix87, no DT_NEEDED. Packaging as fix76-87 (tar rootfs/
prefix 949 entries, placeholder + stored injection, zipalign
ok, v2/v3 same cert 2e75d2f5..., resources.arsc stored, tar
listing inside final APK + extraction check ok: marker,
p7-test fix88, crash fix88 strings, framework-res 42772693B).
Own source only.
