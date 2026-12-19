# P6 notes: real Samsung bootanimation attempt

Goal after P5a PASS (fix10): run the real SM-S911B
`/system/bin/bootanimation` in the skernel rootfs and present its
frames on the host SurfaceView, or identify the precise next
blocker from one DIAG screenshot. Guest proprietary files live
only in the local rootfs/APK, never in this repo.

## What the guest binary does (audit)

- No `bootanimation.zip`: Samsung QMG assets
  `system/media/bootsamsung.qmg` + `bootsamsungloop.qmg`
  (1080x2340). Drawing is CPU QMG decode (`libQmageDecoder`)
  into a Surface lock buffer; the binary imports no EGL/GL
  symbols despite DT_NEEDED-ing EGL/GLES/hwui/media/android/
  androidfw/tinyalsa/jnigraphics.
- It imports no symbols from libmedia, libandroid, libandroidfw,
  libhwui, libGLESv1_CM or libtinyalsa, so those (plus
  libOpenSLES for Qmage, and libjnigraphics with loud-failing
  AndroidBitmap stubs) are replaced by SONAME-matching stubs
  (`skernel/bootanim_stubs.c`). Real closure added instead:
  libQmageDecoder, libexpat, libsecaudioinfo,
  libsecnativefeature, libfloatingfeature, libstdc++.
- Surface path is BLASTBufferQueue: createConnection,
  getPhysicalDisplayIds/Token, getDynamicDisplayInfo,
  setPowerMode, createSurface (`samsungani565`, RGB_565),
  then local BufferQueue allocation + Transaction::apply
  setTransactionState per frame.
- Props: `service.bootanim.exit` is the stop signal,
  `debug.sf.nobootanimation=1` exits immediately, `boot.fps`
  out of range forces 12. p6-test sets exit=0,
  nobootanimation=0, boot.fps=30, runs 12s, then exit=1 and
  waits/kills cleanly. `PowerOn.ogg` does not exist in the
  dump; audio wait is a possible first-run blocker to watch.

## Supervisor / fake HAL work

- Virtual SurfaceFlinger now answers gui
  getDynamicDisplayInfoFromId/Token (13/14) with a 124-byte
  DynamicDisplayInfo (one 64-byte DisplayMode, id 0 =
  activeDisplayModeId, 1080x2340@60; field count proved
  against guest libgui `DisplayMode::readFromParcel`),
  setPowerMode (9), and ui setTransactionState (code 8,
  token-discriminated from gui code 8).
- createSurface reply is the real CreateSurfaceResult
  parcelable (size, handle, layerId, layerName,
  transformHint); no producer binder. frame_test now uses
  `skernel.producer` for its raw producer like libgui_test.
- setTransactionState parses layer_state_t/BufferData,
  presents the GraphicBuffer memfd (RGB565/BGRA/RGB888/stride
  conversion to the RGBA frame file), caches buffers by
  cachedBufferId, and echoes release/completed callbacks.
- Release callback: wire descriptor is
  `android.gui.ITransactionComposerListener` (not
  ...CompletedListener; proved in guest libgui). Code 2
  onReleaseBuffer parcel = token, i32 1, u64 bufferId
  (GraphicBuffer flattenable dwords +28 hi / +32 lo), u64
  framenumber, empty Fence flattenable, u32 transformHint,
  TF_ONE_WAY. Code 1 onTransactionCompleted echoes the
  registered CallbackId in a minimal ListenerStats.
- BLAST allocates locally, so a fake HIDL allocator is
  required: `skernel/fake_allocator.cpp` exports
  `HIDL_FETCH_IAllocator`, allocate is vtable slot 13 and its
  callback order is (Error, stride, handles). It returns
  exactly `count` SKGB memfd handles the fake mapper imports.
  Supervisor getTransport fallback answers PASSTHROUGH for
  mapper@4.0 and allocator@4.0 default instances; both HALs
  are declared passthrough in the rootfs VINTF manifests.
- Fake mapper bpp is format-aware (RGB565 = 2bpp) for
  import size, lock offset and AllocationSize.

## VM validation

- x86 supervisor + frame_test: FRAME-TEST PASS 30 frames
  (real createSurface shape + producer service).
- x86 supervisor + binder_test: BINDER_TEST PASSED.
- Synthetic setTransactionState client: display ids/info
  (124B, mode 0 = active, 1080x2340), RGB565 BufferData
  present, code 2 release and code 1 completed parcels
  byte-exact against the audited shapes.
- Guest libgui/bootanimation do not run meaningfully under
  qemu-user; on-device result is the real test.

## Expected on device

P3/P4/P5 still pass, then P6: hwservicemanager ready,
bootanimation alive after 12s, guestlog BootAnimation QMG
load/draw lines, sf getDynamicDisplayInfo/createSurface
samsungani565/layerState/bufferData/frame/release lines,
Samsung animation on the SurfaceView, `P6-BOOTANIM PASS`,
`P6A-RESULT PASS frames>=10`. If it fails, one DIAG
screenshot should name the blocker (allocator/mapper load,
audio wait, layer_state parse desync, QMG/AndroidBitmap,
or exit-prop handling).

## P6 on-device result + fix1 (2026-12-18 evening)

First device test: bootanimation alive 12s, no draw, screen
stayed on the P5 gradient, `service.bootanim.exit=1` acked
only (not in prop area) so it never exited, shell printed a
weak alive-only PASS. Root causes/fixes:

- Guest libgui `SurfaceComposerClient` resolves the composer
  as **"SurfaceFlingerAIDL"**, while bootanimation main only
  waits for legacy "SurfaceFlinger". The supervisor only
  registered the legacy name, so SCC got null and no surface
  was ever created. Fix: register both names on the same
  virtual ISurfaceComposer node and intercept both in the
  registry route.
- Dynamic props (`service.bootanim.exit`,
  `debug.sf.nobootanimation`, `boot.fps`, `boot.sfbootcomplete`,
  `media.audio_policy`, `persist.sys.sf.hs_mode`,
  `security.ode.cryptkeeper.status`, `vold.crypt.type`,
  `ro.boot.quiescent`, `ro.crypto.state`) are pre-seeded in
  the fixed prop trie (exit=0, nobootanimation=0, boot.fps=30),
  so property_service setprop updates the area and getprop /
  __system_property_get see the new values.
- Dummy ok-reply `media.audio_policy` service registered so
  `wait_for_audio_policy` proceeds immediately.
- Diagnostics: BootAnimation guestlog INFO mirrored to
  stderr, `sf: virt/setTransactionState/frame` mirrored,
  hal-open mirrors .qmg/PowerOn/bootanimation/efs/chameleon,
  app DIAG drops readlink/faccessat spam and includes
  props/setprop/spin/binder registry lines.
- PASS criterion: shell only reports ALIVE; app PASS
  requires ALIVE + frame delta >= 10.
- VM: frame_test PASS 90, binder_test PASSED (registry now
  4 virtual services incl. SurfaceFlingerAIDL + audio dummy).

## P6 fix1 on-device + fix2 diagnostics (2026-12-18 evening)

Fix1 retest: props updated in area, checkService(SurfaceFlinger)
and getService(SurfaceFlingerAIDL/SurfaceFlinger) found,
`sf: setPowerMode accepted`, `sf: getDynamicDisplayInfo code=14
-> 1080x2340 60Hz mode0`. Then no createSurface/QMG/frame
visible, screen stayed P5 gradient, shell reported `Killed`,
`bootanimation exit=137`, `P6-BOOTANIM FAIL` (ALIVE=0: dead
before the 12s check, SIGKILL, not the script's SIGTERM).
Guest disassembly: display-init calls getPhysicalDisplayIds ->
getPhysicalDisplayToken -> setDisplayPowerMode(2) ->
getActiveDisplayMode; on failure it logs `getActiveDisplayMode
fail`/`dtoken is null` and returns -1 (thread dies, main stays
in joinThreadPool). Bp codes 3/6/7/9/14 and the
DynamicDisplayInfo/DisplayMode/HdrCapabilities parcel shapes
were re-verified against guest libgui readFromParcel and match
the supervisor replies. The fix1 DIAG plain last-40 slice cut
the sf: virt/guestlog lines, so the exact stop point was not
visible in one photo.

Fix2 is diagnostics-first: supervisor logs `sf: reply kind/code/
bytes/oneway` for every SF/client txn, spin report prints the
syscall nr, BootAnimation guestlog mirrors at any prio>=3,
hal-open also mirrors /sys/class/lcd, /sys/class/sec and
allocator opens; app DIAG tier-1 selection keeps SF txn/
guestlog/P6/death lines (last 36) plus 10 tier-2 lines in
chronological order; p6-test prints timestamped liveness every
2s so early SIGKILL vs alive-no-draw is distinguishable.
Rootfs version `p6-bootanim-fix2-diag`. VM: frame_test PASS
90 frames, binder_test PASSED.

## P6 fix3: SIGKILL was self-kill; parcelable markers (2026-12-18)

Fix2 retest: QMGs opened, SF codes 3/6/7/9/14, display info
replied, then `Killed`, exit137, DEAD before 12s, no
createSurface/frame. Root cause proved by guest disassembly:

- bootanimation `doCleanup()` logs `stopProcess() Call` /
  `kill() Call`, then `kill(getpid(), 9)`. SIGKILL is its
  normal cleanup when threadLoop ends early -- no external
  killer (not supervisor/script/LMK/OOM).
- threadLoop ended because getActiveDisplayMode failed:
  BpSurfaceComposer reads Status, then
  `Parcel::readParcelable`, which first consumes a non-null
  marker i32 (writeParcelable writes 1). The supervisor
  omitted that marker and the nested markers before
  DisplayMode's Size and HdrCapabilities, with sizes 124/64.
  Reader took 124 as marker, then size=1 (modes count) < 4,
  returned -22. Real sizes: DynamicDisplayInfo 132B,
  DisplayMode 68B. The fix2 note claiming shapes "match" was
  wrong; the synthetic client mirrored the same wrong shape.
- Same marker omission in CreateSurfaceResult reply; fixed
  too before it could bite next.

Fix3: markers+sizes in sf_write_dynamic_display_info and
createSurface reply; frame_test/synth parse like guest Bp;
lean death/dead-reply stderr logs (death-req, BR_DEAD_BINDER
reason, BR_DEAD/FAILED_REPLY, proc-died) so any future
external kill is distinguishable; app DIAG reserves separate
quota for guestlog BootAnimation lines (last 14) vs other
tier-1 (last 26) -- the decisive guestlog was crowded out.
Rootfs version `p6-bootanim-fix3-parcelable-markers`.
VM: SF-SYNTH PASS (display info exc=0 marker=1 size=132
reply=140, mode 1080x2340 active=0, release+completed),
FRAME-TEST PASS 90 frames, BINDER_TEST PASSED.

## P6 fix4: layer_state_t parse (2026-12-18)

Fix3 retest: createSurface samsungani565 layerId=7, mapper/
allocator passthrough, setTransactionState arrived, but
layerState bufferData=0 with bogus what/pos and no frame.
Root causes in supervisor parser (all ours):

- rd_parcelable_skip read the writeParcelable marker (1) as
  the size, so FrameTimelineInfo/WindowInfo/metadata/
  BufferData desynced everything after them.
- layer_state field order was invented in places (floatVector/
  FloatRect before WindowInfo, Region/HdrMetadata as sized
  bytes missing fdCount, metadata without parcelable header,
  a releaseListener binder that does not exist in
  layer_state_t, blur region 64B instead of 40B, stretchEffect
  without flattenable header).
- BufferData shape was invented (cachedId first); real order:
  flags, hasBuffer+GraphicBuffer, hasFence+Fence, frameNumber,
  releaseBufferListener, releaseBufferEndpoint, cached token,
  cached id u64, hasBarrier, barrierFrameNumber, producerId,
  wrapped in writeParcelable marker+size.
- CallbackId/ReleaseCallbackId/ListenerStats parcels also
  lacked parcelable size words.

Fix4 rewrites sf_parse_layer_state/sf_parse_buffer_data in
guest write() order (Samsung A14 libgui has border/dimming/
cachingHint/dropInputMode, no reparent field; bools/bytes are
i32 on wire; WindowInfoHandle writes WindowInfo parcelable).
Cached buffers keyed by u64 buffer id; present RGB565 from
memfd, release via BufferData listener.
Rootfs version `p6-bootanim-fix4-layer-state`.
VM: SF-SYNTH PASS with real-shape parcel (layers=1 layerId=7
what=0x200000 bufferData=1, 4x2 RGB565 red presented as
ff0000ff, release+completed byte-exact with sizes),
FRAME-TEST PASS 90 frames, BINDER_TEST PASSED.

## P6 fix5: real layer_state_t::write shape (disassembly-proved)

Fix4 on device: parser consumed to end (pos 764/1112) but read
handle=null layerId=4/0 what=0 bufferData=0, no frame. Its
synthetic mirrored its own wrong assumptions. Fix5 re-derived
the shape from guest libgui layer_state_t::write (0xe9b7c):

- writeFloatVector + 6-float FloatRect-like field exist after
  color (fix4 denied/removed them).
- WindowInfo::writeToParcel is called directly, no
  writeParcelable marker/size; empty name = single i32 0.
- Region/HdrMetadata helpers write len+payload, NO fdCount
  (unlike Parcel::write(Flattenable) for GraphicBuffer/Fence).
- Extra binder after listeners vector.
- BlurRegion is 64B (u32 + 5 floats + 4 i32 + 6 floats).
- stretchEffect is writeInplace(40), no flattenable header.
- SurfaceControl nullable: bool, client, handle, layerId,
  name string16, 4x u32.

Also adds lean `sf: txnDump` (binder object offsets/types/
handles + first 192B of words) to DIAG so any remaining desync
is visible in one photo. Rootfs `p6-bootanim-fix5-layer-state-real`.
VM: SF-SYNTH PASS with corrected real-shape parcel (layerId=7
what=0x200000 bufferData=1, frame presented, release+completed),
FRAME-TEST PASS 90, BINDER_TEST PASSED. Not yet on device.

## Fix6 (DIAG dump filter + GB01 scan fallback)

Device fix5 photo was byte-identical to fix4 (handle=null
layerId=4/0 what=0 bufferData=0) and no txnDump. APK was NOT
stale: fix5 libskernel.so contains txnDump (fix4: 0), rootfs
version inside the APK was fix5, and the app deletes/re-extracts
rootfs every run. Proven cause of the missing dump:
`printDiagSummary` first filters lines through `pat`, whose sf:
alternatives did not include `txnDump` (tier1 did), so dump
lines never entered `hits`. Rootfs-version was also crowded out
of the tier1 quota.

Fix6:
- MainActivity: `txnDump` added to the first filter; reserved
  DIAG quotas for last 8 txnDump lines + rootfs-version line,
  so both are guaranteed in the final DIAG block.
- Supervisor: layerState log now carries start offset and raw
  surface object type/handle.
- Supervisor GB01 scan fallback: if a setTransactionState
  presents nothing, locate the GraphicBuffer by GB01 magic in
  the parcel, parse the BufferData tail (fence/frameNumber/
  releaseListener) from there, present and send BLAST release.
  Layout-stable regardless of layer_state desync.
- Rootfs `p6-bootanim-fix6-diag-gb01scan`.
VM: SF-SYNTH PASS incl. new scan-fallback case (layers=0 +
GB01 tail -> frame #2 presented, release received),
FRAME-TEST PASS 90, BINDER_TEST PASSED. Not yet on device.

## Fix7 (legacy Parcelable has NO size word; FrameTimelineInfo size)

Device fix6 video: real SAMSUNG Galaxy logo presented via
blast-scan, but only frame #3, static for 12s, P6A FAIL
frames=3. Releases were sent for frames 1/2/3 to listener
owner = bootanimation, yet BLAST never dequeued a 4th buffer
(triple buffering exhausted).

Root cause proved by guest libgui disassembly
(BnTransactionCompletedListener::onTransact 0xe482c,
ReleaseCallbackId/CallbackId/ListenerStats/TransactionStats/
BufferData writeToParcel, BpSurfaceComposer::setTransactionState
0xe0aa0, FrameTimelineInfo::writeToParcel 0x1299d0):

- Legacy android::Parcelable writeParcelable = marker i32 1 +
  payload. There is NO size word; sizes exist only in
  AIDL-generated parcelables (DynamicDisplayInfo etc., fix3).
  Supervisor invented sizes in four places, shifting every
  following field:
  - onReleaseBuffer: size=20 became bufferId low dword, so
    popReleaseBufferCallbackLocked never matched.
  - onTransactionCompleted: sizes 60/48/16 were read as
    counts/ids, callback never fired.
  - BufferData parse: size read consumed flags.
  - CallbackId vector parse: size read shifted id/type.
- FrameTimelineInfo::writeToParcel is called directly (not
  writeParcelable) and writes its own size word first
  (28B total: size, vsyncId i64, inputEventId i32, i64, bool).
  rd_parcelable_skip read 28 as marker and vsyncId-low as
  size, desyncing layers/layer_state (device layerState
  start=84, then start=1112 repeated). Correct layer start
  is 104 (token 72 + FrameTimeline 28 + layerCount 4).

Fix7: remove all four invented sizes, skip FrameTimelineInfo
by its size word, guard implausible layer counts (scan-only),
mirror release/completed logs to stderr for DIAG.
Rootfs `p6-bootanim-fix7-legacy-parcelable`.
VM: SF-SYNTH PASS with real shapes (frameTimeline size=28
pos=100, layerState start=104 layerId=7 what=0x200000
bufferData=1, release bufferId/frame exact, completed
callbackId=123 type=2, scan fallback frame #2),
FRAME-TEST PASS 90, BINDER_TEST PASSED. Not yet on device.

Device fix7 video: logo still static at frame #3, layerState
start=104 layerId=7 what!=0 but bufferData=0 pos=628, frame
presented only via GB01 scan, release sent, no further
transactions, bootanimation alive 12s.

Root cause: LayerMetadata is a legacy Parcelable
(marker + count + key + byteVector; BLAST entry key 7 with an
int64 = 24B). Parser treated count=1 as a size and consumed
only 8B, staying 16B behind, so it read the listener list at
the wrong offset and never captured the CallbackIds; the
frame-rate tail was also read as 36B instead of the real 24B
(byte,byte,byte,uint32,bool,bool). No onTransactionCompleted
was ever sent, so BLAST stalled after frame #3. BLAST
registers two CallbackIds per transaction.

Fix8: legacy LayerMetadata parser, frame-rate tail 24B,
capture up to 8 CallbackIds and echo all of them in
onTransactionCompleted, clear captured callbacks per
setTransactionState, TrustedPresentationListener legacy shape
(marker + binder + int32). Normal BufferData path presents +
release again. Rootfs `p6-bootanim-fix8-layer-metadata-callbacks`.
VM: SF-SYNTH PASS (start=104, listener@480, GB01@716,
bufferData=1 pos=696, blast present, release exact,
transactionCompleted callbacks=2 ids 123/1 + 124/2),
scan fallback PASS, FRAME-TEST PASS 90, BINDER_TEST PASSED.
Not yet on device.
