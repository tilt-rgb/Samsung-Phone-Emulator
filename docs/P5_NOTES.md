# P5 notes — real libgui client (P5a) + zygote assessment

Date: 2026-12-18. Guest: SM-S911B (dm1q) S911BXXS8CYBD, Android 14 /
One UI 6.1.1. Host: Motorola Edge 70, stock, no root.

## Where we are

- P4b PASS on device 2026-12-18: raw-binder frame_test drew 90
  frames to the APK SurfaceView via the supervisor's virtual
  SurfaceFlinger + fake gralloc memfds; hwservicemanager claimed
  hwbinder cleanly.
- P5a (this step): smallest *real-client* step toward One UI Home —
  a guest program linking real `libgui`/`libui`/`libbinder` draws
  through `android::Surface` to the virtual SurfaceFlinger, which
  forces `GraphicBuffer::unflatten` → gralloc mapper
  `importBuffer`/`validateBufferSize` → `GraphicBuffer::lock` →
  mapper `lock`. That requires a fake mapper HAL the guest can
  load in the sandbox, since the QTI mapper impl needs dma-buf heap.

## What the guest expects (verified in super_dump)

- `libui.so` is the mapper client (GraphicBufferMapper,
  Gralloc2/3/4/5Mapper). `preloadHal` tries Gralloc5 (AIDL IMapper
  via servicemanager) first, then HIDL 4/3/2. With no AIDL mapper
  service registered, it falls back to HIDL 4.0 passthrough:
  `IMapper::getService("default", true)` dlopens
  `android.hardware.graphics.mapper@4.0-impl*.so` from
  `/vendor/lib64/hw/` (libhidlbase passthrough search path) and
  calls `HIDL_FETCH_IMapper`. The vendor vintf manifest fragment
  already in the rootfs declares passthrough
  `android.hardware.graphics.mapper@4.0` IMapper/default.
- QTI impl (`mapper@4.0-impl-qti-display.so`) links libdmabufheap —
  dead in sandbox. Substitute: `skernel/fake_mapper.cpp` →
  `vendor/lib64/hw/android.hardware.graphics.mapper@4.0-impl-skernel.so`
  in the rootfs.
- bootanimation was rejected as the P5a client: it pulls
  EGL/GLES/hwui/media/Qmage/tinyalsa. screencap is the reverse
  direction (capture). BLAST (SurfaceComposerClient::createSurface
  + setTransactionState LayerState) is the eventual real path but
  much heavier; deferred.

## Fake mapper ABI (reconstructed, no AOSP headers in VM)

`skernel/guest_abi.h` declares the layouts that cross into guest
libraries, verified against guest binaries:

- `RefBase` = vptr + weakref_impl* (counters in the weakref).
- `hidl_string`/`hidl_vec` = {ptr, u32 size, bool owns} (16 B);
  `hidl_handle` = {native_handle_t*, bool owns} (16 B).
- `hardware::Status` = {i32, i32, std::string} (32 B);
  `Return<T>` = {Status, T}, returned via sret.
- IMapper vtable: RefBase virtuals (dtor×2, onFirstRef,
  onLastStrongRef, onIncStrongAttempted, onLastWeakRef), then 7
  IBase virtuals (interfaceChain, interfaceDescriptor, getHashChain,
  setHALInstrumentation, linkToDeath, ping, getDebugInfo —
  notifySyspropsChanged/unlinkToDeath/debug are non-virtual), then
  IMapper methods in .hal order. Slot check against libui
  Gralloc4Mapper call sites: createDescriptor=13, importBuffer=14,
  freeBuffer=15, validateBufferSize=16, getTransportSize=17,
  lock=18, unlock=19, isSupported=22. Our FakeMapper vtable was
  dumped and matches slot for slot.
- Compiled with clang + libc++ headers (llvmorg-18) + musl C
  headers, `-nostdlib -fno-exceptions -fno-rtti`, linked against
  guest `libutils/libc++/libc/libm/libdl` by path (build-time only;
  guest libs are never committed). Same recipe for the client.

Mapper behavior: buffers are supervisor memfds. The native_handle
carries 1 fd + 10 ints `{'SKGB', slot, w, h, stride, format,
usageLo, usageHi, idLo, idHi}` (GB01 handle ints extended from 2 to
10 in the supervisor; flattened len 60 → 92). importBuffer dups the
fd, mmaps MAP_SHARED, returns an imported handle whose head is a
native_handle header (libui treats it as such) with mapping state
appended. lock returns map + rect offset; unlock/flush return empty
fence; validateBufferSize checks w/h/stride; getTransportSize
1 fd / 10 ints; metadata get answers standard types (id, name,
width, height, layerCount, format, fourcc, modifier, usage,
allocation size, protected, dataspace, blend mode, stride);
set accepts; isSupported always true. Every import logs to stderr
(`skernel-mapper: importBuffer …`) for device diagnosis.

## Supervisor changes (P5a)

- GB01 handle ints 2 → 10 (above).
- dequeueBuffer status now sets BUFFER_NEEDS_REALLOCATION (1<<0)
  when the slot was (re)allocated — real libgui Surface only
  requestBuffers then (bit verified in guest Surface::dequeueBuffer
  disassembly). frame_test updated to accept the bit and to parse
  GB01 by flat_len.
- query(what) enum corrected to system/window.h values (verified
  against guest libgui Surface::query jump table): WIDTH=0,
  HEIGHT=1, FORMAT=2, MIN_UNDEQUEUED_BUFFERS=3,
  QUEUES_TO_WINDOW_COMPOSER=4, DEFAULT_WIDTH=6, DEFAULT_HEIGHT=7,
  CONSUMER_USAGE_BITS=12 → 0x33. The P4b mapping was shifted by one
  and only self-consistent with frame_test; frame_test now queries
  0/1. Query calls are logged.
- `skernel.producer` service: supervisor pre-creates a 720×1280
  surface named "libgui" and registers its producer; get/checkService
  intercept extended from "SurfaceFlinger" to also answer
  "skernel.producer" from the registry when real servicemanager has
  claimed handle 0. Deliberate divergence, documented: the real
  path is createSurface + BLAST. Registry now lists 2 services
  (SurfaceFlinger + skernel.producer); binder_test expectation
  updated.
- IGBP detachBuffer/detachNextBuffer/attachBuffer answer status 0;
  getLastQueuedBuffer answers nonNull=false + status 0 (best-effort
  shapes; log will show if libgui needs more).

## Client: libgui_test

`skernel/libgui_test.cpp`: own `_start`, guest entry points called
via asm labels with exact mangled names (defaultServiceManager,
BpServiceManager::getService, IGraphicBufferProducer::asInterface,
Surface ctor/connect/lock/unlockAndPost/setBuffersFormat — all
verified present in guest libbinder/libgui; note
`Surface::lock(ANativeWindow_Buffer*, ARect*)` mangles with
`20ANativeWindow_Buffer`). Surface object storage is 16 KiB zeroed
(fields seen at +8184 in libgui disassembly). Draws 90 frames:
diagonal gradient + moving white square + magenta border —
deliberately distinct from frame_test's vertical bars so a photo
proves the libgui path. Markers: `LIBGUI-TEST PASS frames=90`,
app-side `P5A-RESULT PASS`.

Rootfs p5 = p4 rootfs + libgui DT_NEEDED closure (51 libs, none
missing; 61 libs in system/lib64, rootfs 26 MB) + fake mapper in
vendor/lib64/hw + libgui_test + p5-test script. APK asset is now
rootfs-p5.tar.gz; MainActivity runs p3-test, p4-test, then p5-test.

VM validation: supervisor x86 frame_test 30 frames PASS (query 0/1,
flatLen 92, frame file seq 30), binder_test PASSED (registry count
2). Guest libgui cannot run under qemu-user meaningfully (seccomp
notify is the supervisor's), so the device run is the real proof.
Expected on device: gradient + white square + magenta border on
SurfaceView, log `skernel-mapper: HIDL_FETCH_IMapper(default)`,
`importBuffer 720x1280 …`, `LIBGUI-TEST PASS`, `P5A-RESULT PASS`.

Known risks on first device run: Gralloc5 AIDL mapper lookup
behaving differently than inferred; Surface ctor/connect calling
producer methods with shapes we answer best-effort (connect listener
parcel, getLastQueuedBuffer, attach/detach); GraphicBuffer metadata
get() calls we answer UNSUPPORTED (plane layouts, compression);
libgui DT_NEEDED closure pulling a lib that probes hardware at load
(libEGL/libGLESv2 are in the closure but should not initialize).

## Zygote assessment (parallel notes, not started)

Goal after graphics: `app_process64` zygote → system_server → One UI
Home. What startup will demand, from the extracted tree:

- Identity/config: `ro.zygote=zygote64_32` → init.zygote64.rc
  (`app_process64 -Xzygote /system/bin --zygote
  --start-system-server --socket-name=zygote`, sockets `zygote` +
  `usap_pool_primary`) plus a 32-bit secondary zygote
  (app_process32) — we can likely skip secondary initially and lie
  about ro.zygote or just never start it; 32-bit guest processes
  (1,962 ARM32 ELFs in tree) are a later problem.
- APEX: runtime (12 MB, already extracted for linker64/bionic),
  art_compressed (23 MB, com.google.android.art), vndk.current +
  vndk.v33, i18n, tzdata, conscrypt, etc. No apexd/mounts in
  sandbox: pre-extract APEX payloads into rootfs `/apex/<name>/`
  dirs (as done for runtime) and generate linker config
  (`/linkerconfig/ld.config.txt`) with namespaces for
  runtime/art/vndk so bionic linker resolves APEX libs. Compressed
  APEX needs decompression at bundle-build time (host side).
- Boot classpath: /system/framework 244 MB, 99 jars, prebuilt
  boot-*.art/.oat/.vdex in framework/arm64 (Samsung + AOSP). ART
  will want dex2oat or accept prebuilt oat if checksums/ISA match;
  properties already in build.prop (dalvik.vm.heapsize=36m,
  usejit=true, dex2oat64.enabled, persist.sys.dalvik.vm.lib.2=
  libart.so). Rootfs bundle grows by hundreds of MB — APK asset
  approach may need splitting or on-device download/extraction from
  the user's own firmware package instead of bundling.
- /data layout: dalvik-cache, /data/system, /data/misc/keystore,
  app data dirs, package manager state. Supervisor path rewriting
  already maps guest /data into rootfs; ownership/mode lies via
  stat rewriting exist. system_server will create most dirs itself
  if permissions appear to succeed.
- Sockets: /dev/socket/zygote + usap_pool via abstract-namespace
  shim (proven pattern from property_service/logdw). Zygote
  fork+specialize: guest installs its own seccomp filter for apps —
  supervisor must fake seccomp() success for guest-installed
  filters (our filter is already installed; nested install would
  stack and break notify). setuid/setgid/capabilities already fake
  success; SELinux context lies per-exe exist, app domains will
  need per-package contexts.
- Services system_server expects at boot: servicemanager (proven),
  hwservicemanager (proven claim), SurfaceFlinger (virtual subset —
  will need BLAST transactions, display config, vsync),
  keystore2/keymint, gatekeeper, power, thermal, sensors, input,
  audio, cameraserver… Stub-as-traces-demand, same as P3/P4.
  Samsung framework services (Knox family) are the kill-risk:
  hard RKP/attestation dependency in system_server or launcher
  boot path ends the One UI Home goal in this model.
- libandroid_runtime closure (app_process64 DT_NEEDED:
  libandroid_runtime, libbinder, libcutils, libhidlbase, liblog,
  libnativeloader, libsigchain, libutils, libwilhelm, libc++…)
  plus ART libs from the APEX — bundle size and load-order probing
  are the first practical steps (P5b: app_process64 --help / zygote
  socket listening, before system_server).

## Next steps

1. Device test P5a APK (this bundle). Fix from logcat/p5a.log.
2. P5b: app_process64 startup probe (ART APEX extracted, linker
   config, zygote socket) — smallest zygote step.
3. BLAST transaction path in virtual SF (createSurface without
   producer divergence, setTransactionState parsing) when
   system_server/WM need it.
4. P4c acceleration (AHardwareBuffer present, host EGL/GLES,
   Vulkan) remains optional; software path is the reference.
