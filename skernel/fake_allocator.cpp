// Fake gralloc allocator (P6): passthrough HIDL impl loaded by
// guest libui Gralloc4Allocator via
// IAllocator::getService("default") -> dlopen of
// android.hardware.graphics.allocator@4.0-impl*.so ->
// HIDL_FETCH_IAllocator. Installed in the rootfs at
// vendor/lib64/hw/android.hardware.graphics.allocator@4.0-impl-skernel.so.
//
// Why it exists: BLASTBufferQueue (bootanimation) allocates its
// own buffers in-process. Surface::lock -> BufferQueueProducer
// dequeue -> GraphicBufferAllocator -> Gralloc4Allocator, whose
// ctor needs an allocator@4.0 service; without one isLoaded() is
// false and dequeue asserts. The supervisor getTransport fallback
// already answers PASSTHROUGH for allocator@4.0/default, so this
// impl is what the guest dlopens next.
//
// Descriptor is the 40-byte blob our fake mapper's
// createDescriptor produced: width, height, layerCount, format,
// usage u64, reservedSize u64. Each allocated buffer is a memfd
// (linear, stride = width pixels) wrapped in the same SKGB
// native_handle the fake mapper imports:
//   1 fd + 10 ints {'SKGB', slot, width, height, stride, format,
//                   usageLo, usageHi, idLo, idHi}
#include "guest_abi.h"

using namespace android;
using namespace android::hardware;
using android::hardware::graphics::allocator::V4_0::IAllocator;
using android::hardware::graphics::mapper::V4_0::Error;
using android::hidl::base::V1_0::DebugInfo;
using android::hidl::base::V1_0::IBase;
using android::hardware::hidl_death_recipient;

extern "C" {
int memfd_create(const char* name, unsigned int flags);
int ftruncate(int fd, long length);
}

// Base destructors are inline in the real generated headers; define
// them here so our derived vtables resolve (same as fake_mapper).
namespace android {
IBinder::~IBinder() {}
namespace hardware {
hidl_death_recipient::~hidl_death_recipient() {}
void hidl_death_recipient::serviceDied(uint64_t) {}
}  // namespace hardware
namespace hidl::base::V1_0 {
IBase::~IBase() {}
}  // namespace hidl::base::V1_0
namespace hardware::graphics::allocator::V4_0 {
IAllocator::~IAllocator() {}
}  // namespace hardware::graphics::allocator::V4_0
}  // namespace android

namespace {

#define ALOG(...)                                          \
    do {                                                   \
        fprintf(stderr, "skernel-allocator: " __VA_ARGS__); \
        fputc('\n', stderr);                               \
        fflush(stderr);                                    \
    } while (0)

constexpr int kMagic = 0x534b4742;  // 'SKGB'
constexpr int kNumInts = 10;
uint32_t g_next_id = 0x534b1000;

int bppForFormat(int32_t format) {
    // HAL_PIXEL_FORMAT: RGBA_8888=1 RGBX_8888=2 RGB_888=3
    // RGB_565=4 BGRA_8888=5. Bootanimation allocates RGB_565.
    if (format == 4) return 2;
    if (format == 3) return 3;
    return 4;
}

class FakeAllocator : public IAllocator {
public:
    FakeAllocator() { ALOG("FakeAllocator ctor this=%p", (void*)this); }
    ~FakeAllocator() override {
        ALOG("FakeAllocator dtor this=%p", (void*)this);
    }

    // IBase (slot order in guest_abi.h)
    bool isRemote() const override { return false; }
    Return<void> interfaceChain(
            std::function<void(const hidl_vec<hidl_string>&)> cb) override {
        hidl_vec<hidl_string> chain;
        chain.resize(2);
        chain[0] = hidl_string(
                "android.hardware.graphics.allocator@4.0::IAllocator");
        chain[1] = hidl_string("android.hidl.base@1.0::IBase");
        cb(chain);
        return Return<void>();
    }
    Return<void> debug(const hidl_handle&,
                       const hidl_vec<hidl_string>&) override {
        return Return<void>();
    }
    Return<void> interfaceDescriptor(
            std::function<void(const hidl_string&)> cb) override {
        cb(hidl_string(
                "android.hardware.graphics.allocator@4.0::IAllocator"));
        return Return<void>();
    }
    Return<void> getHashChain(
            std::function<void(const hidl_vec<hidl_array<uint8_t, 32>>&)> cb)
            override {
        cb(hidl_vec<hidl_array<uint8_t, 32>>());
        return Return<void>();
    }
    Return<void> setHALInstrumentation() override {
        return Return<void>();
    }
    Return<bool> linkToDeath(const sp<hidl_death_recipient>&,
                             uint64_t) override {
        return Return<bool>(true);
    }
    Return<void> ping() override { return Return<void>(); }
    Return<void> getDebugInfo(
            std::function<void(const DebugInfo&)> cb) override {
        DebugInfo info{getpid(), 0, 1, 0};
        cb(info);
        return Return<void>();
    }
    Return<void> notifySyspropsChanged() override {
        return Return<void>();
    }
    Return<bool> unlinkToDeath(const sp<hidl_death_recipient>&) override {
        return Return<bool>(true);
    }

    // IAllocator: callback is (Error, stride, handles). Guest
    // reads exactly count handles on success with no size check,
    // so either return all of them or fail before the callback.
    Return<void> allocate(
            const hidl_vec<uint8_t>& descriptor, uint32_t count,
            std::function<void(Error, uint32_t,
                               const hidl_vec<hidl_handle>&)> cb)
            override {
        if (descriptor.size() < 40 || count == 0 || count > 16) {
            ALOG("allocate bad descriptor size=%zu count=%u",
                 descriptor.size(), count);
            cb(Error::BAD_DESCRIPTOR, 0, hidl_vec<hidl_handle>());
            return Return<void>();
        }
        const uint8_t* d = descriptor.data();
        uint32_t width, height, layer_count;
        int32_t format;
        uint64_t usage, reserved;
        memcpy(&width, d + 0, 4);
        memcpy(&height, d + 4, 4);
        memcpy(&layer_count, d + 8, 4);
        memcpy(&format, d + 12, 4);
        memcpy(&usage, d + 16, 8);
        memcpy(&reserved, d + 24, 8);
        (void)layer_count;
        if (!width || !height || width > 4096 || height > 4096) {
            ALOG("allocate bad dims %ux%u fmt=%d", width, height,
                 format);
            cb(Error::BAD_DESCRIPTOR, 0, hidl_vec<hidl_handle>());
            return Return<void>();
        }
        uint32_t stride = width;  // pixels, linear
        size_t size = (size_t)stride * height * bppForFormat(format) +
                      (size_t)reserved;
        hidl_vec<hidl_handle> handles;
        handles.resize(count);
        for (uint32_t i = 0; i < count; i++) {
            int fd = memfd_create("skernel-gralloc", 1 /*MFD_CLOEXEC*/);
            if (fd < 0 || ftruncate(fd, (long)size) < 0) {
                ALOG("allocate memfd/ftruncate %zu failed", size);
                if (fd >= 0) close(fd);
                for (uint32_t j = 0; j < i; j++) {
                    const native_handle_t* h =
                            handles[j].getNativeHandle();
                    if (h) {
                        if (h->data[0] >= 0) close(h->data[0]);
                        free((void*)h);
                    }
                }
                cb(Error::NO_RESOURCES, 0, hidl_vec<hidl_handle>());
                return Return<void>();
            }
            auto* h = static_cast<native_handle_t*>(
                    calloc(1, sizeof(native_handle_t) +
                                      (1 + kNumInts) * sizeof(int)));
            uint32_t id = g_next_id++;
            h->version = (int)sizeof(native_handle_t);
            h->numFds = 1;
            h->numInts = kNumInts;
            h->data[0] = fd;
            h->data[1] = kMagic;
            h->data[2] = (int)i;  // slot
            h->data[3] = (int)width;
            h->data[4] = (int)height;
            h->data[5] = (int)stride;
            h->data[6] = format;
            h->data[7] = (int)(uint32_t)usage;
            h->data[8] = (int)(uint32_t)(usage >> 32);
            h->data[9] = (int)id;
            h->data[10] = 0;
            handles[i] = hidl_handle(h);
            ALOG("allocate %ux%u stride=%u fmt=%d usage=%#llx "
                 "fd=%d id=%#x (%u/%u)",
                 width, height, stride, format,
                 (unsigned long long)usage, fd, id, i + 1, count);
        }
        cb(Error::NONE, stride, handles);
        // Guest imported (mapper dup'ed the fd) or cloned each
        // handle inside the callback; release our copies.
        for (uint32_t i = 0; i < count; i++) {
            const native_handle_t* h = handles[i].getNativeHandle();
            if (h) {
                if (h->data[0] >= 0) close(h->data[0]);
                free((void*)h);
            }
        }
        return Return<void>();
    }
};

}  // namespace

extern "C" IAllocator* HIDL_FETCH_IAllocator(const char* name) {
    ALOG("HIDL_FETCH_IAllocator(%s)", name ? name : "(null)");
    return new FakeAllocator();
}
