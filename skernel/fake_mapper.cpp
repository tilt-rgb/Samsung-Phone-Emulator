// Fake gralloc mapper (P5a): substitute for the QTI mapper HAL impl
// (android.hardware.graphics.mapper@4.0-impl-qti-display.so) inside
// the skernel rootfs at vendor/lib64/hw/. Guest libui
// (Gralloc4Mapper) loads it passthrough-style via
// IMapper::getService("default") -> dlopen of
// android.hardware.graphics.mapper@4.0-impl*.so -> HIDL_FETCH_IMapper.
//
// Buffers are supervisor memfds (RGBA8888 linear). The native_handle
// we import carries 1 fd + 10 ints:
//   {'SKGB', slot, width, height, stride, format,
//    usageLo, usageHi, idLo, idHi}
// importBuffer dups the fd, mmaps it, and returns an imported handle
// whose first bytes are a native_handle header (libui treats the
// imported pointer as native_handle* for flatten/transport size),
// with mapping state appended after the handle ints.
#include "guest_abi.h"

using namespace android;
using namespace android::hardware;
using namespace android::hardware::graphics::mapper::V4_0;
using android::hidl::base::V1_0::DebugInfo;
using android::hidl::base::V1_0::IBase;
using android::hardware::hidl_death_recipient;

// Base destructors are inline in the real generated headers; define
// them here so our derived vtables resolve.
namespace android {
IBinder::~IBinder() {}
namespace hardware {
hidl_death_recipient::~hidl_death_recipient() {}
void hidl_death_recipient::serviceDied(uint64_t) {}
}  // namespace hardware
namespace hidl::base::V1_0 {
IBase::~IBase() {}
}  // namespace hidl::base::V1_0
namespace hardware::graphics::mapper::V4_0 {
IMapper::~IMapper() {}
}  // namespace hardware::graphics::mapper::V4_0
}  // namespace android

namespace {

// Diagnostic log (P5a SIGSEGV hunt): stderr + explicit fflush so the
// last mapper call before a crash is visible in the captured output.
#define MLOG(...)                                       \
    do {                                                \
        fprintf(stderr, "skernel-mapper: " __VA_ARGS__); \
        fputc('\n', stderr);                            \
        fflush(stderr);                                 \
    } while (0)

constexpr int kMagic = 0x534b4742;  // 'SKGB'
constexpr int kNumInts = 10;

struct Imported {
    native_handle_t h;
    int data[1 + kNumInts];  // fd + ints
    void* map;
    size_t size;
    uint32_t width, height, stride;
    int32_t format;
    uint64_t usage;
    uint64_t id;
    char name[32];
};

int bppForFormat(int32_t format) {
    // HAL_PIXEL_FORMAT: RGBA_8888=1 RGBX_8888=2 RGB_888=3
    // RGB_565=4 BGRA_8888=5. Bootanimation uses RGB_565 (2bpp);
    // hardcoding 4bpp made lock offsets/size wrong for it (P6).
    if (format == 4) return 2;
    if (format == 3) return 3;
    return 4;
}

Imported* asImported(void* buffer) {
    if (!buffer) return nullptr;
    auto* imp = static_cast<Imported*>(buffer);
    if (imp->h.numFds != 1 || imp->h.numInts != kNumInts ||
        imp->data[1] != kMagic)
        return nullptr;
    return imp;
}

hidl_vec<uint8_t> encodeU64(uint64_t v) {
    hidl_vec<uint8_t> out;
    out.resize(8);
    memcpy(out.data(), &v, 8);
    return out;
}
hidl_vec<uint8_t> encodeI32(int32_t v) {
    hidl_vec<uint8_t> out;
    out.resize(4);
    memcpy(out.data(), &v, 4);
    return out;
}
hidl_vec<uint8_t> encodeString(const char* s) {
    hidl_vec<uint8_t> out;
    size_t n = strlen(s) + 1;
    out.resize(n);
    memcpy(out.data(), s, n);
    return out;
}

// StandardMetadataType values (graphics/common AIDL).
enum : int64_t {
    kBufferId = 1, kName = 2, kWidth = 3, kHeight = 4, kLayerCount = 5,
    kPixelFormatRequested = 6, kPixelFormatFourcc = 7,
    kPixelFormatModifier = 8, kUsage = 9, kAllocationSize = 10,
    kProtectedContent = 11, kCompression = 12, kInterlaced = 13,
    kChromaSiting = 14, kPlaneLayouts = 15, kCrop = 16, kDataspace = 17,
    kBlendMode = 18, kStride = 23,
};

bool isStandard(const IMapper::MetadataType& t) {
    return strcmp(t.name.c_str(),
                  "android.hardware.graphics.common.StandardMetadataType") == 0;
}

class FakeMapper : public IMapper {
public:
    FakeMapper() { MLOG("FakeMapper ctor this=%p", (void*)this); }
    ~FakeMapper() override { MLOG("FakeMapper dtor this=%p", (void*)this); }

    // IBase (slot order in guest_abi.h; log every entry so a crash
    // between HIDL_FETCH and importBuffer names the exact call)
    bool isRemote() const override {
        MLOG("isRemote -> false");
        return false;
    }
    Return<void> interfaceChain(
            std::function<void(const hidl_vec<hidl_string>&)> cb) override {
        MLOG("interfaceChain enter");
        hidl_vec<hidl_string> chain;
        chain.resize(2);
        chain[0] = hidl_string("android.hardware.graphics.mapper@4.0::IMapper");
        chain[1] = hidl_string("android.hidl.base@1.0::IBase");
        cb(chain);
        MLOG("interfaceChain cb done");
        return Return<void>();
    }
    Return<void> debug(const hidl_handle&,
                       const hidl_vec<hidl_string>&) override {
        MLOG("debug enter");
        return Return<void>();
    }
    Return<void> interfaceDescriptor(
            std::function<void(const hidl_string&)> cb) override {
        MLOG("interfaceDescriptor enter");
        cb(hidl_string("android.hardware.graphics.mapper@4.0::IMapper"));
        return Return<void>();
    }
    Return<void> getHashChain(
            std::function<void(const hidl_vec<hidl_array<uint8_t, 32>>&)> cb) override {
        MLOG("getHashChain enter");
        cb(hidl_vec<hidl_array<uint8_t, 32>>());
        return Return<void>();
    }
    Return<void> setHALInstrumentation() override {
        MLOG("setHALInstrumentation enter");
        return Return<void>();
    }
    Return<bool> linkToDeath(const sp<hidl_death_recipient>&, uint64_t) override {
        MLOG("linkToDeath enter");
        return Return<bool>(true);
    }
    Return<void> ping() override {
        MLOG("ping enter");
        return Return<void>();
    }
    Return<void> getDebugInfo(std::function<void(const DebugInfo&)> cb) override {
        MLOG("getDebugInfo enter");
        DebugInfo info{getpid(), 0, 1, 0};
        cb(info);
        return Return<void>();
    }
    Return<void> notifySyspropsChanged() override {
        MLOG("notifySyspropsChanged enter");
        return Return<void>();
    }
    Return<bool> unlinkToDeath(const sp<hidl_death_recipient>&) override {
        MLOG("unlinkToDeath enter");
        return Return<bool>(true);
    }

    // IMapper
    Return<void> createDescriptor(
            const BufferDescriptorInfo& d,
            std::function<void(Error, const hidl_vec<uint8_t>&)> cb) override {
        MLOG("createDescriptor enter");
        // Descriptor = raw fields; our allocator path is unused in
        // P5a (supervisor allocates), this only needs to round-trip
        // through getFromBufferDescriptorInfo-shaped callers.
        hidl_vec<uint8_t> out;
        out.resize(40);
        uint8_t* p = out.data();
        memcpy(p + 0, &d.width, 4);
        memcpy(p + 4, &d.height, 4);
        memcpy(p + 8, &d.layerCount, 4);
        memcpy(p + 12, &d.format, 4);
        memcpy(p + 16, &d.usage, 8);
        memcpy(p + 24, &d.reservedSize, 8);
        cb(Error::NONE, out);
        return Return<void>();
    }

    Return<void> importBuffer(const hidl_handle& rawHandle,
                              std::function<void(Error, void*)> cb) override {
        MLOG("importBuffer enter");
        const native_handle_t* raw = rawHandle.getNativeHandle();
        if (!raw || raw->numFds < 1 || raw->numInts < kNumInts ||
            raw->data[1] != kMagic) {
            MLOG("importBuffer bad handle "
                 "numFds=%d numInts=%d magic=%#x",
                    raw ? raw->numFds : -1, raw ? raw->numInts : -1,
                    raw && raw->numInts > 0 ? raw->data[1] : 0);
            cb(Error::BAD_BUFFER, nullptr);
            return Return<void>();
        }
        auto* imp = static_cast<Imported*>(calloc(1, sizeof(Imported)));
        imp->h.version = (int)sizeof(native_handle_t);
        imp->h.numFds = 1;
        imp->h.numInts = kNumInts;
        imp->data[0] = dup(raw->data[0]);
        for (int i = 0; i < kNumInts; i++) imp->data[1 + i] = raw->data[1 + i];
        imp->width = (uint32_t)raw->data[3];
        imp->height = (uint32_t)raw->data[4];
        imp->stride = (uint32_t)raw->data[5];
        imp->format = raw->data[6];
        imp->usage = (uint64_t)(uint32_t)raw->data[7] |
                     ((uint64_t)(uint32_t)raw->data[8] << 32);
        imp->id = (uint64_t)(uint32_t)raw->data[9] |
                  ((uint64_t)(uint32_t)raw->data[10] << 32);
        imp->size = (size_t)imp->stride * imp->height *
                    bppForFormat(imp->format);
        memcpy(imp->name, "skernel-gralloc", 16);
        if (imp->data[0] < 0 || imp->size == 0) {
            free(imp);
            cb(Error::BAD_BUFFER, nullptr);
            return Return<void>();
        }
        imp->map = mmap(nullptr, imp->size, 1 /*PROT_READ*/ | 2 /*PROT_WRITE*/,
                        1 /*MAP_SHARED*/, imp->data[0], 0);
        if (imp->map == (void*)-1) {
            imp->map = nullptr;
            close(imp->data[0]);
            free(imp);
            cb(Error::NO_RESOURCES, nullptr);
            return Return<void>();
        }
        MLOG("importBuffer %ux%u stride=%u fmt=%d fd=%d map=%p",
                imp->width, imp->height, imp->stride, imp->format,
                imp->data[0], imp->map);
        cb(Error::NONE, imp);
        return Return<void>();
    }

    Return<void> freeBuffer(void* buffer,
                            std::function<void(Error)> cb) override {
        MLOG("freeBuffer enter");
        Imported* imp = asImported(buffer);
        if (!imp) { cb(Error::BAD_BUFFER); return Return<void>(); }
        if (imp->map) munmap(imp->map, imp->size);
        if (imp->data[0] >= 0) close(imp->data[0]);
        free(imp);
        cb(Error::NONE);
        return Return<void>();
    }

    Return<Error> validateBufferSize(void* buffer,
                                     const BufferDescriptorInfo& d,
                                     uint32_t stride) override {
        MLOG("validateBufferSize enter %ux%u stride=%u", d.width,
             d.height, stride);
        Imported* imp = asImported(buffer);
        if (!imp) return Return<Error>(Error::BAD_BUFFER);
        if (d.width != imp->width || d.height != imp->height ||
            (stride && stride != imp->stride))
            return Return<Error>(Error::BAD_VALUE);
        return Return<Error>(Error::NONE);
    }

    Return<void> getTransportSize(
            void* buffer,
            std::function<void(Error, uint32_t, uint32_t)> cb) override {
        MLOG("getTransportSize enter");
        if (!asImported(buffer)) {
            cb(Error::BAD_BUFFER, 0, 0);
            return Return<void>();
        }
        cb(Error::NONE, 1, kNumInts);
        return Return<void>();
    }

    Return<void> lock(void* buffer, uint64_t, const Rect& r,
                      const hidl_handle& acquireFence,
                      std::function<void(Error, void*)> cb) override {
        MLOG("lock enter rect left=%d top=%d w=%d h=%d", r.left, r.top,
             r.width, r.height);
        Imported* imp = asImported(buffer);
        if (!imp || !imp->map) {
            cb(Error::BAD_BUFFER, nullptr);
            return Return<void>();
        }
        const native_handle_t* fence = acquireFence.getNativeHandle();
        if (fence && fence->numFds > 0 && fence->data[0] >= 0)
            close(fence->data[0]);  // supervisor fences are pre-signaled
        uint8_t* p = static_cast<uint8_t*>(imp->map);
        int bpp = bppForFormat(imp->format);
        if (r.top > 0) p += (size_t)r.top * imp->stride * bpp;
        if (r.left > 0) p += (size_t)r.left * bpp;
        cb(Error::NONE, p);
        return Return<void>();
    }

    Return<void> unlock(
            void* buffer,
            std::function<void(Error, const hidl_handle&)> cb) override {
        MLOG("unlock enter");
        cb(asImported(buffer) ? Error::NONE : Error::BAD_BUFFER, hidl_handle());
        return Return<void>();
    }
    Return<void> flushLockedBuffer(
            void* buffer,
            std::function<void(Error, const hidl_handle&)> cb) override {
        MLOG("flushLockedBuffer enter");
        cb(asImported(buffer) ? Error::NONE : Error::BAD_BUFFER, hidl_handle());
        return Return<void>();
    }
    Return<void> rereadLockedBuffer(
            void* buffer, std::function<void(Error)> cb) override {
        MLOG("rereadLockedBuffer enter");
        cb(asImported(buffer) ? Error::NONE : Error::BAD_BUFFER);
        return Return<void>();
    }
    Return<void> isSupported(
            const BufferDescriptorInfo&,
            std::function<void(Error, bool)> cb) override {
        MLOG("isSupported enter");
        cb(Error::NONE, true);
        return Return<void>();
    }

    Return<void> get(void* buffer, const MetadataType& t,
                     std::function<void(Error, const hidl_vec<uint8_t>&)> cb) override {
        Imported* imp = asImported(buffer);
        if (!imp || !isStandard(t)) {
            cb(Error::UNSUPPORTED, hidl_vec<uint8_t>());
            return Return<void>();
        }
        switch (t.value) {
            case kBufferId: cb(Error::NONE, encodeU64(imp->id)); break;
            case kName: cb(Error::NONE, encodeString(imp->name)); break;
            case kWidth: cb(Error::NONE, encodeU64(imp->width)); break;
            case kHeight: cb(Error::NONE, encodeU64(imp->height)); break;
            case kLayerCount: cb(Error::NONE, encodeU64(1)); break;
            case kPixelFormatRequested:
                cb(Error::NONE, encodeI32(imp->format)); break;
            case kPixelFormatFourcc:
                // 'AB24' DRM_FORMAT_ABGR8888-ish; RGBA8888 byte order.
                cb(Error::NONE, encodeU64(0x34324241ULL)); break;
            case kPixelFormatModifier: cb(Error::NONE, encodeU64(0)); break;
            case kUsage: cb(Error::NONE, encodeU64(imp->usage)); break;
            case kAllocationSize: cb(Error::NONE, encodeU64(imp->size)); break;
            case kProtectedContent: cb(Error::NONE, encodeU64(0)); break;
            case kCompression:
            case kInterlaced:
            case kChromaSiting: {
                // ExtendableType { string name; int64 value; } encoded
                // as name bytes + value; libgralloctypes decoders for
                // these expect the gralloc4 stream form. Empty name +
                // 0 = standard NONE-ish. Best effort; not on the
                // Surface lock/queue path.
                hidl_vec<uint8_t> out;
                out.resize(9);
                memset(out.data(), 0, 9);
                cb(Error::NONE, out);
                break;
            }
            case kDataspace: cb(Error::NONE, encodeI32(0)); break;
            case kBlendMode: cb(Error::NONE, encodeI32(0)); break;
            case kStride: cb(Error::NONE, encodeU64(imp->stride)); break;
            default: cb(Error::UNSUPPORTED, hidl_vec<uint8_t>()); break;
        }
        return Return<void>();
    }

    Return<Error> set(void* buffer, const MetadataType&,
                      const hidl_vec<uint8_t>&) override {
        return Return<Error>(asImported(buffer) ? Error::NONE
                                                 : Error::BAD_BUFFER);
    }

    Return<void> getFromBufferDescriptorInfo(
            const BufferDescriptorInfo& d, const MetadataType& t,
            std::function<void(Error, const hidl_vec<uint8_t>&)> cb) override {
        if (!isStandard(t)) {
            cb(Error::UNSUPPORTED, hidl_vec<uint8_t>());
            return Return<void>();
        }
        switch (t.value) {
            case kName: cb(Error::NONE, encodeString(d.name.c_str())); break;
            case kWidth: cb(Error::NONE, encodeU64(d.width)); break;
            case kHeight: cb(Error::NONE, encodeU64(d.height)); break;
            case kLayerCount: cb(Error::NONE, encodeU64(d.layerCount)); break;
            case kPixelFormatRequested: cb(Error::NONE, encodeI32(d.format)); break;
            case kUsage: cb(Error::NONE, encodeU64(d.usage)); break;
            case kAllocationSize:
                cb(Error::NONE, encodeU64((uint64_t)d.width * d.height *
                                          bppForFormat(d.format)));
                break;
            case kStride: cb(Error::NONE, encodeU64(d.width)); break;
            default: cb(Error::UNSUPPORTED, hidl_vec<uint8_t>()); break;
        }
        return Return<void>();
    }

    Return<void> listSupportedMetadataTypes(
            std::function<void(Error, const hidl_vec<MetadataTypeDescription>&)> cb) override {
        cb(Error::NONE, hidl_vec<MetadataTypeDescription>());
        return Return<void>();
    }
    Return<void> dumpBuffer(
            void* buffer,
            std::function<void(Error, const BufferDump&)> cb) override {
        cb(asImported(buffer) ? Error::NONE : Error::BAD_BUFFER, BufferDump());
        return Return<void>();
    }
    Return<void> dumpBuffers(
            std::function<void(Error, const hidl_vec<BufferDump>&)> cb) override {
        cb(Error::NONE, hidl_vec<BufferDump>());
        return Return<void>();
    }
    Return<void> getReservedRegion(
            void* buffer,
            std::function<void(Error, void*, uint64_t)> cb) override {
        cb(asImported(buffer) ? Error::NONE : Error::BAD_BUFFER, nullptr, 0);
        return Return<void>();
    }
};

}  // namespace

extern "C" IMapper* HIDL_FETCH_IMapper(const char* name) {
    MLOG("HIDL_FETCH_IMapper(%s)", name ? name : "(null)");
    return new FakeMapper();
}
