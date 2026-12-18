// P5a real libgui client: draws through guest libgui/libui to the
// supervisor's virtual SurfaceFlinger. This is the first guest code
// path that exercises GraphicBuffer::unflatten -> fake mapper
// importBuffer/validateBufferSize -> GraphicBuffer::lock -> mapper
// lock, instead of the raw-binder frame_test.
//
// Producer acquisition is a deliberate P5a shortcut: the supervisor
// pre-creates a surface and registers its IGraphicBufferProducer as
// service "skernel.producer" (intercepted like "SurfaceFlinger").
// The real path (SurfaceComposerClient::createSurface + BLAST) is
// the next step; here we construct android::Surface directly on the
// producer and use connect/lock/unlockAndPost.
//
// Guest library entry points are called via asm labels with exact
// mangled names so we need no AOSP headers; layouts that matter
// (sp<T> = pointer, ANativeWindow_Buffer) are declared locally.
#include "guest_abi.h"

using namespace android;

namespace {

// Diagnostic checkpoints (P5a SIGSEGV hunt): stderr + fflush so the
// last checkpoint before a crash survives. stdout to a pipe is fully
// buffered, so plain printf checkpoints were lost on SIGSEGV.
#define CKPT(...)                                       \
    do {                                                \
        fprintf(stderr, "libgui_test: CKPT " __VA_ARGS__); \
        fputc('\n', stderr);                            \
        fflush(stderr);                                 \
        fflush(stdout);                                 \
    } while (0)

struct ANativeWindow_Buffer {
    int32_t width;
    int32_t height;
    int32_t stride;
    int32_t format;
    void* bits;
    uint32_t reserved[6];
};
struct ARect {
    int32_t left, top, right, bottom;
};

// Opaque guest objects; oversized zeroed storage, leaked on purpose
// (process exits right after; refcounts are not the thing under test).
alignas(16) uint8_t g_surface[16384];  // fields seen at +8184 in libgui

extern "C" {
// libbinder: sp<IServiceManager> defaultServiceManager()
// Returns sp<> BY VALUE: sp is non-trivial, so AAPCS64 passes the
// return-object address in x8 (sret). Declaring this as
// void(sp<IBinder>* out) put &sm in x0 and left x8 garbage ->
// libbinder wrote through x8 -> SIGSEGV (P5a on-device, exit 139).
sp<IBinder> defaultServiceManager()
        asm("_ZN7android21defaultServiceManagerEv");
// defaultServiceManager() returns the legacy IServiceManager,
// concretely a ServiceManagerShim wrapping os::IServiceManager --
// NOT an os::BpServiceManager. Calling BpServiceManager::getService
// on it was wrong twice over (P5a on-device exit 139 after the
// defaultServiceManager fix): (1) the AIDL Bp method returns
// binder::Status BY VALUE via sret x8 (disasm: mov x19,x8 then
// str x8,[x19],#8), so declaring it int-returning left x8 garbage;
// (2) `this` layout differs (Bp mRemote at +16 vs Shim
// mServiceManager at +8). Use the Shim's own legacy API instead:
// sp<IBinder> ServiceManagerShim::checkService(String16 const&) const
// -- sp return via x8, this in x0, &name in x1 (disasm verified).
struct String16 {
    const void* mString;
};
void string16Ctor(String16* self, const char* s)
        asm("_ZN7android8String16C1EPKc");
void string16Dtor(String16* self)
        asm("_ZN7android8String16D1Ev");
sp<IBinder> smCheckService(void* self, const String16& name)
        asm("_ZNK7android18ServiceManagerShim12checkServiceERKNS_8String16E");
// libgui: sp<IGraphicBufferProducer> IGraphicBufferProducer::asInterface(sp<IBinder> const&)
// Same sret rule as defaultServiceManager: sp<> return goes via x8,
// the binder argument is the first regular arg (x0).
sp<IBinder> gbpAsInterface(const sp<IBinder>& binder)
        asm("_ZN7android22IGraphicBufferProducer11asInterfaceERKNS_2spINS_7IBinderEEE");
// libgui: Surface(sp<IGraphicBufferProducer> const&, bool, sp<IBinder> const&)
void surfaceCtor(void* self, const sp<IBinder>& producer, bool controlledByApp,
                 const sp<IBinder>& surfaceControlHandle)
        asm("_ZN7android7SurfaceC1ERKNS_2spINS_22IGraphicBufferProducerEEEbRKNS1_INS_7IBinderEEE");
int surfaceConnect(void* self, int api)
        asm("_ZN7android7Surface7connectEi");
int surfaceLock(void* self, ANativeWindow_Buffer* out, ARect* dirty)
        asm("_ZN7android7Surface4lockEP20ANativeWindow_BufferP5ARect");
int surfaceUnlockAndPost(void* self)
        asm("_ZN7android7Surface13unlockAndPostEv");
int surfaceSetBuffersFormat(void* self, int format)
        asm("_ZN7android7Surface16setBuffersFormatEi");
}

void drawFrame(ANativeWindow_Buffer& buf, int frame) {
    // Distinct from frame_test's vertical bars: diagonal gradient +
    // moving white square + magenta border, so a screenshot proves
    // the libgui path, not a stale frame.
    uint32_t* px = static_cast<uint32_t*>(buf.bits);
    int w = buf.width, h = buf.height, stride = buf.stride;
    int sq = 120;
    int sx = (frame * 8) % (w > sq ? w - sq : 1);
    int sy = (frame * 5) % (h > sq ? h - sq : 1);
    for (int y = 0; y < h; y++) {
        uint32_t* row = px + (size_t)y * stride;
        for (int x = 0; x < w; x++) {
            uint8_t r = (uint8_t)((x + frame * 2) & 0xff);
            uint8_t g = (uint8_t)((y + frame) & 0xff);
            uint8_t b = (uint8_t)(((x + y) >> 1) & 0xff);
            uint32_t c = 0xff000000u | (b << 16) | (g << 8) | r;  // RGBA8888 LE
            if (x < 6 || y < 6 || x >= w - 6 || y >= h - 6)
                c = 0xffff00ffu;  // magenta border
            if (x >= sx && x < sx + sq && y >= sy && y < sy + sq)
                c = 0xffffffffu;  // moving white square
            row[x] = c;
        }
    }
}

}  // namespace

extern "C" int libgui_test_main(int argc, char** argv) {
    int frames = argc > 1 ? 90 : 90;
    (void)argv;
    setvbuf(stdout, nullptr, _IOLBF, 0);
    setvbuf(stderr, nullptr, _IONBF, 0);
    printf("libgui_test: start pid=%d\n", getpid());
    fflush(stdout);

    CKPT("before defaultServiceManager");
    sp<IBinder> sm = defaultServiceManager();
    CKPT("after defaultServiceManager sm=%p", (void*)sm.get());
    if (!sm) { printf("LIBGUI-TEST FAIL no service manager\n"); return 1; }
    printf("libgui_test: service manager %p\n", (void*)sm.get());

    String16 producerName;
    string16Ctor(&producerName, "skernel.producer");
    CKPT("before checkService(skernel.producer)");
    sp<IBinder> producerBinder = smCheckService(sm.get(), producerName);
    CKPT("after checkService binder=%p", (void*)producerBinder.get());
    string16Dtor(&producerName);
    printf("libgui_test: checkService(skernel.producer) binder=%p\n",
           (void*)producerBinder.get());
    int rc = 0;
    if (!producerBinder) {
        printf("LIBGUI-TEST FAIL no producer\n");
        return 1;
    }

    CKPT("before IGraphicBufferProducer::asInterface");
    sp<IBinder> producer = gbpAsInterface(producerBinder);
    CKPT("after asInterface producer=%p", (void*)producer.get());
    if (!producer) { printf("LIBGUI-TEST FAIL asInterface\n"); return 1; }
    printf("libgui_test: producer %p\n", (void*)producer.get());

    memset(g_surface, 0, sizeof(g_surface));
    sp<IBinder> noHandle;
    CKPT("before Surface ctor");
    surfaceCtor(g_surface, producer, false, noHandle);
    CKPT("after Surface ctor");
    printf("libgui_test: Surface constructed\n");

    CKPT("before setBuffersFormat(1)");
    rc = surfaceSetBuffersFormat(g_surface, 1 /*RGBA_8888*/);
    CKPT("after setBuffersFormat rc=%d", rc);
    printf("libgui_test: setBuffersFormat rc=%d\n", rc);
    CKPT("before connect(CPU)");
    rc = surfaceConnect(g_surface, 1 /*NATIVE_WINDOW_API_CPU*/);
    CKPT("after connect rc=%d", rc);
    printf("libgui_test: connect rc=%d\n", rc);
    if (rc != 0) { printf("LIBGUI-TEST FAIL connect\n"); return 1; }

    for (int i = 0; i < frames; i++) {
        ANativeWindow_Buffer buf{};
        if (i == 0) CKPT("before first Surface::lock");
        rc = surfaceLock(g_surface, &buf, nullptr);
        if (i == 0)
            CKPT("after first lock rc=%d %dx%d stride=%d fmt=%d bits=%p",
                 rc, buf.width, buf.height, buf.stride, buf.format,
                 buf.bits);
        if (rc != 0 || !buf.bits) {
            printf("LIBGUI-TEST FAIL lock frame=%d rc=%d bits=%p\n", i, rc,
                   buf.bits);
            return 1;
        }
        if (i == 0)
            printf("libgui_test: locked %dx%d stride=%d format=%d bits=%p\n",
                   buf.width, buf.height, buf.stride, buf.format, buf.bits);
        drawFrame(buf, i);
        if (i == 0) CKPT("before first unlockAndPost");
        rc = surfaceUnlockAndPost(g_surface);
        if (i == 0) CKPT("after first unlockAndPost rc=%d", rc);
        if (rc != 0) {
            printf("LIBGUI-TEST FAIL unlockAndPost frame=%d rc=%d\n", i, rc);
            return 1;
        }
        if (i % 30 == 0) printf("libgui_test: queued frame %d\n", i);
        usleep(16000);
    }
    printf("LIBGUI-TEST PASS frames=%d\n", frames);
    return 0;
}

extern "C" void _start() {
    // Stack layout at entry: argc, argv[0..], NULL, envp..., auxv.
    // bionic linker has already run constructors for DT_NEEDED libs
    // when it jumps here (we are the main executable, PT_INTERP set).
    int argc;
    char** argv;
    asm volatile("mov %0, sp" : "=r"(argv));
    argc = (int)(uintptr_t)argv[0];
    argv = argv + 1;
    int rc = libgui_test_main(argc, argv);
    _exit(rc);
}
