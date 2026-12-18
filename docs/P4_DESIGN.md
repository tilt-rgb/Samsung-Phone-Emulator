# skernel P4 — APK shell + graphics path

Status 2026-12-18: P3 passed on device (stock Edge 70, Android 16,
no root, locked bootloader). Real Samsung servicemanager claimed
handle 0, `Found 1 services: manager: [android.os.IServiceManager]`,
`Service manager: found`. Guest: SM-S911B (dm1q) Android 14 /
One UI 6.1.1 userspace. Host: Motorola Edge 70, Snapdragon 7 Gen 4,
Adreno 722, 8 GB RAM. Goal unchanged: One UI Home on screen (P5).

P4 has two independent halves that must meet in the middle:

- **P4a**: move skernel from adb shell domain into an APK (app
  domain). Everything so far ran as `u:r:shell:s0` from
  `/data/local/tmp`; the final product is an app, and app domain is
  strictly more restricted. This is a kill-risk for the whole
  no-root premise, so it comes first and alone.
- **P4b/P4c**: get a guest-drawn frame onto a host Surface, first
  software-rendered, then hardware-accelerated.

Design only; nothing here is implemented yet. Unknowns that need
device checks are listed explicitly at the end.

## Guest graphics inventory (from super_dump, 2026-12-18)

Present in the extracted SM-S911B tree:

- `/system/bin/surfaceflinger` (7.6 MB), init service class
  `core animation`, user system, groups graphics/drmrpc/readproc,
  caps SYS_NICE/SYS_RESOURCE. Normal linker64 (not bootstrap).
- `/system/bin/hwservicemanager` (bootstrap linker), servicemanager
  already proven.
- Composer HAL: `vendor.qti.hardware.display.composer-service`
  (820 KB) + `android.hardware.graphics.composer@2.1..2.4.so`
  interface libs. This is the HIDL composer 2.x family (SDM-backed),
  not AIDL composer3.
- Allocator: `vendor.qti.hardware.display.allocator-service`
  (36 KB, thin) + `android.hardware.graphics.mapper@4.0-impl-qti-display.so`,
  `libgralloc.qti.so`, `libgralloccore.so`, `gralloc.default.so`
  (in vendor/lib64/hw), `libsdmcore.so` and the SDM stack.
- GPU userspace: `vendor/lib64/egl/{libEGL_adreno,libGLESv1_CM_adreno,
  libGLESv2_adreno,eglSubDriverAndroid}.so`, `libEGL_adreno.so` /
  `libGLESv2_adreno.so` also at vendor/lib64 top level,
  `vendor/lib64/hw/vulkan.adreno.so`, `ro.hardware.egl=adreno`,
  `ro.hardware.vulkan=adreno`. These are Adreno 740 (kalama) builds
  talking to `/dev/kgsl-3d0`.
- Framework side: `libgui.so`, `libui.so`, `libhwui.so`,
  `libvulkan.so`, `libEGL.so` in system/lib64; `bootanimation`
  binary present (useful early client: draws without system_server).
- Other HAL services present that SF/zygote will eventually want:
  keymint (`android.hardware.security.keymint-service`), gatekeeper,
  sensors multihal, power.samsung, thermal, health, memtrack.
  69 service executables in vendor/bin/hw total.

## P4a — APK / app-domain execution

### What changes vs shell domain

1. **seccomp-notify from an app process.** The supervisor installs
   `SECCOMP_RET_USER_NOTIF` on guest children it forks. Unprivileged
   seccomp (with `PR_SET_NO_NEW_PRIVS` or CAP_SYS_ADMIN) is allowed
   for apps in principle, and zygote itself installs a seccomp filter
   on every app process — but that cuts both ways: the app process
   already runs under zygote's filter, and stacking a second filter
   is allowed (filters compose, most restrictive wins), yet
   `SECCOMP_RET_USER_NOTIF` specifically, `SECCOMP_IOCTL_NOTIF_ADDFD`,
   and `pidfd_getfd` (used for binder fd passing and unix-socket
   dup) from `untrusted_app` domain are **unverified**. SELinux may
   deny `process:seccomp` or the ioctls. This is the single biggest
   unknown in P4a and must be tested before any APK polish.
2. **W^X.** Already solved in P1 by mapping guest code executable
   ourselves from anonymous memory / memfd; the loader never execs a
   file from writable storage. In an APK the same loader runs from a
   native library; guest ELF bytes come from app-private files read
   as data. No new W^X problem expected, but `mmap PROT_EXEC` on
   memfd from app domain is also unverified (shell domain allowed
   it). Fallback if memfd-exec is denied: anonymous `mmap
   PROT_READ|WRITE`, copy, `mprotect PROT_EXEC` — also possibly
   denied by SELinux `execmem`. One of the two must work or the
   no-root premise dies here.
3. **Phantom process limits.** Android 12+ caps phantom processes
   (child processes of apps not in a cgroup the system tracks) at 32
   by default and kills excess, with CPU-time accounting. Guest
   init/zygote/system_server/SF/HALs will exceed 32 processes
   quickly in P5. Mitigations, in order of preference:
   - Keep guest process count low early (P4 needs ~5).
   - Request the app be exempted via `cmd appops set
     --uid <pkg> ...`? There is no public API; the limit is
     controlled by device_config `activity_manager/max_phantom_processes`
     and per-app exemption is not user-grantable on stock. The user
     *can* raise it via adb (`device_config put activity_manager
     max_phantom_processes 2147483647`) — acceptable for a
     developer-mode tool, must be documented, and is a real
     usability wart for distribution.
   - Longer term: run guest processes as threads of fewer host
     processes is not viable (guest assumes fork/exec semantics).
   Unknown: Edge 70 / Motorola Android 16 phantom behavior and
   whether the adb device_config override sticks. Device check.
4. **Rootfs in app storage.** Guest tree is ~13 GB extracted
   (system 7.6 + vendor 2.8 + product 1.7 + rest). App-private
   storage (`filesDir`) on 256 GB device is fine capacity-wise, but:
   - First-run extraction/import UX: user supplies firmware zip,
     app extracts super partitions (EROFS) itself, or user pushes a
     prepared rootfs via adb for P4. For P4a test, adb-push a
     minimal rootfs into `filesDir` via `run-as` (debuggable build)
     or app import from Downloads. Do not bundle guest files in the
     APK (proprietary, and size).
   - Filesystem semantics: app storage is F2FS/ext4 with casefold
     possibly; guest expects case-sensitive, symlinks, xattrs maybe.
     Symlinks in filesDir work. SELinux labels will all be
     `app_data_file` — supervisor path translation already hides
     host paths, and guest-visible ownership/mode are lied about, so
     this mostly matters where guest mmaps files directly (libs via
     memfd already avoid it).
   - `execve` of guest binaries never happens on host (loader), so
     noexec mount on app data is irrelevant.
5. **Native packaging.** skernel is a single C file, static-pie
   aarch64 today. For APK: build as `libskernel.so` (NDK, arm64-v8a
   only) exposing JNI entry points, or ship as `libskernel_exec.so`
   in `jniLibs` and exec it from `nativeLibraryDir` (the classic
   trick: files in nativeLibraryDir are executable). Exec-from-
   nativeLibraryDir is simpler: supervisor stays a standalone
   process, identical to adb testing, and guest children fork from
   it. Risk: Android 14+ may restrict exec of native libs? It is
   still used by terminal apps (Termux uses filesDir exec with
   targetSdk tricks; nativeLibraryDir exec is the sanctioned path).
   Verify on device. JNI-in-process is the fallback but then
   supervisor shares process with UI (crash coupling, signal
   handling, fork from a multithreaded JVM process — fork in a
   threaded process plus seccomp-notify is asking for trouble).
   Recommendation: **exec from nativeLibraryDir**, supervisor as
   its own process, UI process talks to it over a unix socket
   (abstract namespace already proven) for lifecycle + surface fd
   passing.
6. **Surface bridge.** UI: `SurfaceView` (or `TextureView` if
   transform needed; SurfaceView preferred for direct composition).
   The host `ANativeWindow` / `Surface` fd must reach whoever
   composites guest frames:
   - Pass the Surface's buffer queue endpoint to the supervisor via
     binder (host binder, real one) or by dup'ing the fd over the
     control socket. From native code, `ANativeWindow_fromSurface`
     in UI process, then the underlying `IGraphicBufferProducer`
     binder can be marshalled to the supervisor process, which
     reconnects as a producer. That is exactly how a normal app
     renders; supervisor becomes a normal host producer.
   - Input: touch/key events from the View forwarded over control
     socket to supervisor, injected into guest input path later
     (P5; P4b needs no input, maybe tap-to-advance).
   - Lifecycle: surface created/destroyed/resized, app backgrounded
     (guest keeps running? freeze guest processes with SIGSTOP when
     backgrounded to survive phantom/CPU accounting), rotation.

### P4a proof

APK installs on stock Edge 70, extracts/imports minimal rootfs,
execs skernel from nativeLibraryDir, runs the P3 test suite
(binder_test + real servicemanager `Found 1 manager`) in app
domain, output visible in app UI/log. No adb shell involved after
install + rootfs push.

Kill criteria P4a:
- seccomp-notify/ADDFD/pidfd_getfd denied in app domain with no
  workaround, or both memfd-exec and anon-execmem denied → no-root
  APK premise broken; fallback is adb-shell-only tool or
  Shizuku-style privileged helper (changes product, needs decision).
- Phantom limit kills guest processes at counts P4 needs and the
  device_config override does not work on this build.

## P4b — first guest-drawn frame (graphics options ranked)

### Option 1 (recommended): replace guest SF+HWC with supervisor compositor

Supervisor implements the guest-visible graphics services itself
over the P3 binder shim:

- `ISurfaceComposer` (guest servicemanager name `SurfaceFlinger`)
  subset: createDisplay/createSurface, transaction apply
  (setLayer, setPosition, setSize, show/hide, setBuffer via
  BufferQueue), vsync callback registration faked with a timer.
- Guest clients (bootanimation, later system_server/zygote apps)
  allocate buffers through a guest gralloc we also fake (below),
  queue them via guest BufferQueue (libgui in guest talks binder to
  our ISurfaceComposer + IGraphicBufferProducer we implement).
- Supervisor composites queued layers in software (memcpy/blit,
  later GPU) into the host Surface from P4a.

Why first: guest SF is 7.6 MB of assumptions — composer HAL,
gralloc mapper, display config, vsync hardware, color management,
Samsung extensions. Replacing it keeps the guest client side
(libgui/hwui, the part apps actually use) real while the
server side is ours and debuggable. This mirrors the P3 decision
(supervisor registry first, real servicemanager when ready).

Cost: ISurfaceComposer surface area is large and versioned
(Android 14 parcel formats, LayerState transactions, BufferQueue
producer/consumer protocol with fences). Subset for bootanimation /
a test client is tractable; full system_server will exercise much
more (display power, brightness, screenshot, inputflinger
interaction). Expect iteration.

### Option 2: run real guest SurfaceFlinger + fake HWC/gralloc HALs

Run guest SF binary; supervisor (or guest-side stub daemons)
provides:
- hwservicemanager (real guest binary) + HIDL composer 2.4 HAL
  implemented by us as a guest process registering
  `android.hardware.graphics.composer@2.4::IComposer/default`,
  presenting one virtual display, accepting layers, compositing in
  software, signaling fences.
- Allocator/mapper: guest `vendor.qti...allocator-service` will try
  to allocate via ION/dma-buf heaps (`/dev/dma_heap/*`) — absent in
  sandbox. Replace with our allocator HAL returning memfd-backed
  buffers; mapper impl must map them in each client process
  (memfd fd passing over binder already works in P3).
- Display config / vsync: fake in composer HAL.

Why second: more faithful (real SF scheduling, transactions,
BufferQueue server side), and if it works P5 gets SF behavior for
free. But SF startup touches many services (display config,
power, thermal, scheduler, stats), Samsung SF may probe vendor
extensions, and debugging is inside a 7.6 MB binary via guestlog.
Do this after Option 1 proves buffers+compositing, or if Option 1
parcel surface explodes.

### Option 3: run guest SF + real QTI composer/allocator HALs

Almost certainly dead in sandbox: SDM composer opens
`/dev/dri/card0` / KGSL, allocator opens dma-buf heaps, both need
kernel drivers and privileges an app does not have. Listed for
completeness; do not attempt unless P4c host-lib substitution
changes the picture.

### Gralloc / buffers (needed by both options 1 and 2)

- **Software-first buffers**: allocate guest graphic buffers as
  memfd (RGBA8888, linear), pass fd over guest binder (P3 fd
  passing proven), guest clients mmap and CPU-render (hwui has a
  software pipeline; `debug.hwui.renderer` / skiagl vs skiavk vs
  software). Supervisor mmaps same memfd, blits to host Surface.
  Fences: fake with already-signaled sync fds / eventfd; guest
  BufferQueue fence waits must not block forever.
- **AHardwareBuffer bridge (P4c)**: supervisor allocates host
  `AHardwareBuffer` (public NDK API), passes its fd/handle into
  guest as the gralloc buffer; guest maps it (host gralloc handle
  format is opaque — guest mapper must not interpret it, our fake
  mapper just mmaps the fd). If host buffer is GPU-tiled, CPU mmap
  may be slow or wrong-format; request linear usage flags first.
  Win: zero-copy into host Surface if formats match.
- **dma-buf/ION faking**: guest code opening `/dev/ion`,
  `/dev/dma_heap/system` etc. gets supervisor fake fds backed by
  memfd with ioctl emulation for the allocation calls actually
  used. Only implement what traces show; do not build a general
  ION emulator.
- **Host vendor lib substitution (P4c, the Adreno question)**:
  guest EGL/GLES/Vulkan libs are Adreno 740 builds; host is Adreno
  722 (Snapdragon 7 Gen 4). Both are Adreno with KGSL kernel
  interface, but: (a) app domain access to `/dev/kgsl-3d0` —
  normal apps use GPU via host vendor libs loaded by host linker
  from host vendor partition; guest libs opening kgsl directly
  from app domain is unverified and likely SELinux-denied;
  (b) 740 userspace may check GPU id and refuse 722, or use
  features 722 lacks; (c) substitution direction that actually
  makes sense: replace guest `libEGL_adreno/libGLESv2_adreno/
  vulkan.adreno` with **host** Adreno 722 builds extracted from
  the Edge 70, keeping guest libEGL/libvulkan loaders. Host libs
  expect host gralloc handles and host linker namespaces
  (vendor libs link against host libc/libutils versions — guest
  bionic is Android 14, host is Android 16; ABI drift risk).
  This is a P4c experiment, not a P4b dependency. Software
  rendering must work first so there is a fallback and a
  correctness reference.

### Daemons needed before/with SF (order)

1. servicemanager — proven P3.
2. hwservicemanager — real guest binary, bootstrap linker,
   needs `/dev/hwbinder` (P3 shim domain exists; hwbinder without
   claim returns DEAD_REPLY today — hwservicemanager claiming it
   is the P4b prerequisite test) + vintf manifest parsing
   (configs already in bundle).
3. Our composer/allocator HAL stubs (Option 2) or supervisor
   ISurfaceComposer (Option 1) — no guest HAL daemons.
4. keystore/keymint/gatekeeper: not needed for first frame;
   system_server (P5) will want keystore2 + keymint. Stub later.
5. power/thermal/sensors/lights/memtrack: SF may query some;
   stub services returning defaults as traces demand. Do not
   pre-build all 69 HALs.

### P4b proof

Guest client (bootanimation if it cooperates, else a small guest
test client using libgui SurfaceComposerClient, else raw
ISurfaceComposer parcels from binder_test-style code) draws a
known pattern (color bars / moving rectangle) software-rendered,
visible in the APK SurfaceView on the Edge 70, sustained vsync-ish
updates, no host GPU involved.

Kill criteria P4b:
- Guest libgui/BufferQueue protocol requires kernel features the
  shim cannot fake (e.g. fence ioctls with real sync semantics
  that deadlock when faked) and Option 2 SF path fails the same
  way → graphics premise broken; reassess.
- Buffer fd passing at frame rate through seccomp-notify is too
  slow to sustain even 10 fps software blit (measure; supervisor
  is single-threaded and every guest syscall traps — frame path
  must avoid per-pixel/per-syscall supervisor work; blit is
  supervisor-side memcpy, should be fine at 1080p30 ≈ 250 MB/s).

### P4c — hardware acceleration

Ladder: (1) AHardwareBuffer zero-copy present of software-rendered
guest buffers; (2) guest hwui GPU pipeline with host-lib
substitution (EGL/GLES first, Vulkan later); (3) guest Vulkan via
host vulkan.adreno. Each step optional; One UI Home at software
rendering with GPU present may already be usable for the goal.

Kill criteria P4c: kgsl access denied from app domain and host
libs refuse to load/run under guest linker → stay software +
AHardwareBuffer present; goal still reachable, performance is the
cost. Not a project kill.

## Concrete next bundle/test for Mason

Step 1 (no APK yet, adb, 10 minutes): device checks that gate P4a.
```bash
adb shell ls -l /dev/kgsl-3d0 /dev/kvm
adb shell pm list features | grep -iE 'vulkan|virtual'
adb shell dumpsys activity settings | grep -i phantom
adb shell getprop ro.build.version.sdk; adb shell getprop ro.hardware.vulkan
adb shell cmd device_config get activity_manager max_phantom_processes
```
Step 2: minimal P4a APK (debuggable): UI with log view +
SurfaceView; on launch execs skernel from nativeLibraryDir against
rootfs pushed to filesDir; runs P3 test; shows
`Found 1 services: manager` in UI. That single result validates
seccomp-notify, ADDFD, pidfd_getfd, memfd-exec, and phantom
behavior in app domain — or names the exact denial.
Step 3: P4b bundle: rootfs + hwservicemanager + guest test client;
supervisor ISurfaceComposer subset; color bars on SurfaceView.

## Unknowns needing device checks (honest list)

- seccomp-notify + ADDFD + pidfd_getfd from untrusted_app domain.
- memfd PROT_EXEC / anon execmem from app domain.
- exec from nativeLibraryDir on Motorola Android 16.
- Phantom process limit value/behavior + device_config override.
- /dev/kgsl-3d0 access from app domain; host Vulkan version/device
  (Adreno 722) via `pm list features` / vulkaninfo-style check.
- Host vendor lib extraction feasibility (are Edge 70 EGL/Vulkan
  libs readable from app domain / via adb pull of vendor partition
  paths — likely not without root; may need firmware package).
- Surface fd/binder passing from UI process to supervisor process
  under app SELinux (same app, should be fine).
- Guest SF Samsung extensions probing (only if Option 2).
