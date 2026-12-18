# P4b notes: first guest-drawn frame

Status 2026-12-18: implemented, VM-validated, device test pending.
P4a passed on device the same day (app domain, `untrusted_app_34`).

## What runs

Supervisor pre-registers a **virtual SurfaceFlinger** service
(`"SurfaceFlinger"` in its registry, answered by the supervisor
itself, never a guest process). Guest clients talk to it over the
P3 binder shim. Buffers are **fake gralloc**: memfds allocated by
the supervisor, fd passed to the guest, guest mmaps and draws,
supervisor composites the queued buffer to `--frame-file`
(`SKFR` header + RGBA, atomic tmp+rename). The APK polls that file
and blits to a SurfaceView (software present; AHardwareBuffer
zero-copy is P4c).

Guest client for the proof is `skernel/frame_test.c`, a raw binder
client (no libgui): getService -> createConnection -> createSurface
-> connect -> dequeueBuffer/requestBuffer -> draw color bars +
moving block -> queueBuffer, 90 frames at 720x1280 by default.

Why not bootanimation/libgui yet: real libgui `GraphicBuffer::
unflatten` calls the guest gralloc mapper `importBuffer`, which
needs the QTI mapper HAL / dma-buf path that cannot work in the
sandbox. A fake mapper substitution is the next step after this
proof; the raw client parses the GB01 flattenable itself and mmaps
the memfd directly.

## Parcel formats used (A14, researched from AOSP sources)

- ISurfaceComposer (`android.ui.ISurfaceComposer`, AIDL):
  bootFinished=1, createDisplayEventConnection=2,
  createConnection=3, createDisplay=4, destroyDisplay=5,
  getPhysicalDisplayIds=6, getPhysicalDisplayToken=7.
  Replies carry the AIDL exception header (i32 0) first.
  `setTransactionState` is not in the AIDL interface; it keeps a
  legacy tag after the AIDL range. Exact value not yet pinned;
  supervisor accepts/logs placeholder code 1000 without parsing
  LayerState (BLAST step).
- ISurfaceComposerClient (`android.gui.ISurfaceComposerClient`):
  createSurface=1 (name string8, flags i32, parent binder,
  LayerMetadata), clearLayerFrameStats=2, getLayerFrameStats=3,
  mirrorSurface=4, mirrorDisplay=5, getSchedulingPolicy=6.
  No width/height/format in createSurface; real libgui sets those
  via transaction. **Deliberate divergence**: our createSurface
  reply appends an IGraphicBufferProducer binder after the handle
  (pre-BLAST shape), because A14 CreateSurfaceResult
  {handle, layerId, layerName, transformHint} carries no producer
  (buffers arrive via BLASTBufferQueue + setBuffer transactions).
  The raw client uses the appended producer directly.
- IGraphicBufferProducer (`android.gui.IGraphicBufferProducer`,
  hand-written Bp/Bn, status i32 last, no exception header):
  requestBuffer=1, dequeueBuffer=2, detachBuffer=3,
  detachNextBuffer=4, attachBuffer=5, queueBuffer=6,
  cancelBuffer=7, query=8, connect=9, disconnect=10,
  setSidebandStream=11, allocateBuffers=12, allowAllocation=13,
  setGenerationNumber=14, getConsumerName=15,
  setMaxDequeuedBufferCount=16, setAsyncMode=17,
  getNextFrameNumber=18, setSharedBufferMode=19,
  setAutoRefresh=20, setDequeueTimeout=21, getLastQueuedBuffer=22,
  getUniqueId=23.
  dequeueBuffer(w,h,format,usage) -> slot, fenceNonNull, [fence],
  status. requestBuffer(slot) -> nonNull, GraphicBuffer
  flattenable, status. queueBuffer(slot, QueueBufferInput) ->
  QueueBufferOutput flattenable, status.
- Flattenable: i32 flattenedLen, i32 fdCount, payload padded to 4,
  then fd objects.
- GraphicBuffer GB01 payload (13 words + handle ints):
  'GB01', width, height, stride, format, layerCount, usage lo,
  id hi, id lo, generationNumber, numFds, numInts, usage hi,
  then handle ints ('SKGB', slot); the memfd travels as the
  flattenable fd.
- QueueBufferOutput payload prefix: width, height, transformHint,
  numPendingBuffers, nextFrameNumber (u64), bufferReplaced,
  maxBufferCount, result, then FrameEventHistoryDelta (zeroed).

## Routing gaps (documented, accepted for P4b)

- If real servicemanager claimed handle 0, get/checkService for
  "SurfaceFlinger" is intercepted and answered from the supervisor
  registry (virtual service cannot register itself).
  listServices still goes to real servicemanager and will not show
  SurfaceFlinger.
- Without a real servicemanager, supervisor registry list shows
  exactly 1 service: SurfaceFlinger (binder_test updated).
- Single layer, no vsync queue: queueBuffer composites immediately
  and frees the slot. 4 slots per surface, dequeue may resize.
- hwservicemanager hwbinder claim is checked in p4-test
  (binary + android.hidl.token@1.0/libhidl-gen-utils/libhidlbase
  closure added to bundle); claim itself is generic shim code.

## P4a cleanup in the same change

- binder_test rebuilt musl (was glibc static, died SIGSYS mid-test
  in app domain, leaving test.echo registered). Makefile targets
  `binder_test-musl`, `frame_test-musl`.
- Supervisor `--linger SEC` (default 5): after the initial guest
  exits, leftover tracees are killed instead of lingering
  (P4a showed a 10 s linger). `--linger 0` waits forever.

## VM validation

x86_64 supervisor + x86 frame_test: 30 frames 320x240,
FRAME-TEST PASS, frame file header SKFR seq=30, pixel check
(red bar, yellow bar, black block, white border). binder_test
VM: BINDER_TEST PASSED (registry resume count=1 SurfaceFlinger).
