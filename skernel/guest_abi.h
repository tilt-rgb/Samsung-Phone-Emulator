// Minimal reconstructed guest (Samsung A14 / bionic / libc++) ABI
// declarations for P5a: fake gralloc mapper + real libgui client.
//
// We do not have AOSP/NDK headers in the VM, so the few types whose
// layout crosses into guest libraries are declared here with layouts
// verified against the extracted guest binaries (disassembly /
// dynsym / AOSP .hal definitions). Only what P5a needs:
//
//  - android::RefBase: vptr + weakref_impl* (mStrong/mWeak live in
//    the weakref, verified in libutils RefBase ctor disassembly).
//  - HIDL types: hidl_string/hidl_vec are {ptr, u32 size, bool owns}
//    (16 bytes), hidl_handle is {native_handle_t*, bool owns} (16).
//  - hardware::Status is {i32 exception, i32 error, std::string}
//    (32 bytes); Return<T> is {Status, T}, Return<void> is {Status}.
//    Both are non-trivial, so HIDL methods return them via sret.
//  - IMapper 4.0 vtable: RefBase virtuals (dtor x2, onFirstRef,
//    onLastStrongRef, onIncStrongAttempted, onLastWeakRef), then 7
//    IBase virtuals, then IMapper methods in .hal order. Slot check
//    against libui Gralloc4Mapper call sites: createDescriptor=13,
//    importBuffer=14, freeBuffer=15, validateBufferSize=16,
//    getTransportSize=17, lock=18, unlock=19, isSupported=22.
//    (notifySyspropsChanged/unlinkToDeath/debug are non-virtual in
//    IBase, which is why only 7 IBase slots precede IMapper.)
#pragma once

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <functional>
#include <string>
#include <vector>

extern "C" {
// bionic libc (guest) -- declared here to avoid musl header drift.
void* malloc(size_t);
void free(void*);
void* calloc(size_t, size_t);
void* memcpy(void*, const void*, size_t);
void* memset(void*, int, size_t);
size_t strlen(const char*);
int strcmp(const char*, const char*);
int close(int);
int dup(int);
int fstat(int, void*);
void* mmap(void*, size_t, int, int, int, long);
int munmap(void*, size_t);
int getpid(void);
int usleep(unsigned int);
[[noreturn]] void _exit(int);
}

struct native_handle {
    int version;
    int numFds;
    int numInts;
    int data[0];
};
typedef native_handle native_handle_t;

namespace android {

// RefBase layout: vptr, weakref_impl* mWeak. The weakref holds
// {vptr, RefBase* mBase, atomic<i32> mStrong, atomic<i32> mWeak}.
class RefBase {
public:
    RefBase();
    virtual ~RefBase();
    virtual void onFirstRef();
    virtual void onLastStrongRef(const void* id);
    virtual bool onIncStrongAttempted(uint32_t flags, const void* id);
    virtual void onLastWeakRef(const void* id);
    void incStrong(const void* id) const;
    void decStrong(const void* id) const;
private:
    void* mWeak;
};

template <typename T>
class sp {
public:
    sp() : m_ptr(nullptr) {}
    sp(T* p) : m_ptr(p) { if (p) p->incStrong(this); }
    sp(const sp& o) : m_ptr(o.m_ptr) { if (m_ptr) m_ptr->incStrong(this); }
    ~sp() { if (m_ptr) m_ptr->decStrong(this); }
    sp& operator=(const sp& o) {
        if (o.m_ptr) o.m_ptr->incStrong(this);
        if (m_ptr) m_ptr->decStrong(this);
        m_ptr = o.m_ptr;
        return *this;
    }
    T* get() const { return m_ptr; }
    T* operator->() const { return m_ptr; }
    explicit operator bool() const { return m_ptr != nullptr; }
private:
    T* m_ptr;
};

class IBinder : public RefBase {
public:
    ~IBinder() override;
};

namespace hardware {

template <typename T>
struct hidl_vec {
    T* mBuffer;
    uint32_t mSize;
    bool mOwnsBuffer;
    hidl_vec() : mBuffer(nullptr), mSize(0), mOwnsBuffer(false) {}
    hidl_vec(const T* data, size_t n) : mBuffer(nullptr), mSize(0), mOwnsBuffer(false) {
        resize(n);
        for (size_t i = 0; i < n; i++) mBuffer[i] = data[i];
    }
    ~hidl_vec() { if (mOwnsBuffer) delete[] mBuffer; }
    void resize(size_t n) {
        if (mOwnsBuffer) delete[] mBuffer;
        mSize = (uint32_t)n;
        mBuffer = n ? new T[n]() : nullptr;
        mOwnsBuffer = n != 0;
    }
    size_t size() const { return mSize; }
    T* data() { return mBuffer; }
    const T* data() const { return mBuffer; }
    T& operator[](size_t i) { return mBuffer[i]; }
    const T& operator[](size_t i) const { return mBuffer[i]; }
};

struct hidl_string {
    const char* mBuffer;
    uint32_t mSize;
    bool mOwnsBuffer;
    hidl_string() : mBuffer(""), mSize(0), mOwnsBuffer(false) {}
    hidl_string(const char* s) : mBuffer(s ? s : ""), mSize(s ? (uint32_t)strlen(s) : 0), mOwnsBuffer(false) {}
    ~hidl_string() { if (mOwnsBuffer) free((void*)mBuffer); }
    const char* c_str() const { return mBuffer ? mBuffer : ""; }
    size_t size() const { return mSize; }
};

struct hidl_handle {
    const native_handle_t* mHandle;
    bool mOwnsHandle;
    hidl_handle() : mHandle(nullptr), mOwnsHandle(false) {}
    hidl_handle(const native_handle_t* h) : mHandle(h), mOwnsHandle(false) {}
    ~hidl_handle() {}
    const native_handle_t* getNativeHandle() const { return mHandle; }
};

template <typename T, size_t N>
struct hidl_array {
    T mData[N];
};

class Status {
public:
    Status() : mException(0), mErrorCode(0), mMessage() {}
    bool isOk() const { return mException == 0; }
private:
    int32_t mException;
    int32_t mErrorCode;
    std::string mMessage;
};

namespace details {
struct return_status {
    Status mStatus;
    return_status() {}
    bool isOk() const { return mStatus.isOk(); }
};
}  // namespace details

template <typename T>
class Return : public details::return_status {
public:
    Return(T v) : mVal(v) {}
    T value() const { return mVal; }
private:
    T mVal;
};
template <>
class Return<void> : public details::return_status {
public:
    Return() {}
};

}  // namespace hardware

namespace hidl::base::V1_0 {

struct DebugInfo {
    int32_t pid;
    uint64_t ptr;
    int32_t arch;
    int32_t pad;
};

class hidl_death_recipient : public RefBase {
public:
    ~hidl_death_recipient() override;
    virtual void serviceDied(uint64_t cookie);
};

class IBase : public RefBase {
public:
    ~IBase() override;
    virtual hardware::Return<void> interfaceChain(
            std::function<void(const hardware::hidl_vec<hardware::hidl_string>&)> cb) = 0;
    virtual hardware::Return<void> interfaceDescriptor(
            std::function<void(const hardware::hidl_string&)> cb) = 0;
    virtual hardware::Return<void> getHashChain(
            std::function<void(const hardware::hidl_vec<hardware::hidl_array<uint8_t, 32>>&)> cb) = 0;
    virtual hardware::Return<void> setHALInstrumentation() = 0;
    virtual hardware::Return<bool> linkToDeath(const sp<hidl_death_recipient>& recipient,
                                               uint64_t cookie) = 0;
    virtual hardware::Return<void> ping() = 0;
    virtual hardware::Return<void> getDebugInfo(
            std::function<void(const DebugInfo&)> cb) = 0;
};

}  // namespace hidl::base::V1_0

namespace hardware::graphics::mapper::V4_0 {

enum class Error : int32_t {
    NONE = 0,
    BAD_DESCRIPTOR = 1,
    BAD_BUFFER = 2,
    BAD_VALUE = 3,
    NO_RESOURCES = 4,
    UNSUPPORTED = 5,
};

class IMapper : public hidl::base::V1_0::IBase {
public:
    struct BufferDescriptorInfo {
        hidl_string name;
        uint32_t width;
        uint32_t height;
        uint32_t layerCount;
        int32_t format;
        uint64_t usage;
        uint64_t reservedSize;
    };
    struct Rect {
        int32_t left;
        int32_t top;
        int32_t width;
        int32_t height;
    };
    struct MetadataType {
        hidl_string name;
        int64_t value;
    };
    struct MetadataTypeDescription {
        MetadataType metadataType;
        hidl_string description;
        bool isGettable;
        bool isSettable;
    };
    struct MetadataDump {
        MetadataType metadataType;
        hidl_vec<uint8_t> metadata;
    };
    struct BufferDump {
        hidl_vec<MetadataDump> metadataDump;
    };

    ~IMapper() override;
    virtual Return<void> createDescriptor(
            const BufferDescriptorInfo& description,
            std::function<void(Error, const hidl_vec<uint8_t>&)> cb) = 0;
    virtual Return<void> importBuffer(
            const hidl_handle& rawHandle,
            std::function<void(Error, void*)> cb) = 0;
    virtual Return<void> freeBuffer(
            void* buffer,
            std::function<void(Error)> cb) = 0;
    virtual Return<Error> validateBufferSize(
            void* buffer, const BufferDescriptorInfo& description,
            uint32_t stride) = 0;
    virtual Return<void> getTransportSize(
            void* buffer,
            std::function<void(Error, uint32_t, uint32_t)> cb) = 0;
    virtual Return<void> lock(
            void* buffer, uint64_t cpuUsage, const Rect& accessRegion,
            const hidl_handle& acquireFence,
            std::function<void(Error, void*)> cb) = 0;
    virtual Return<void> unlock(
            void* buffer,
            std::function<void(Error, const hidl_handle&)> cb) = 0;
    virtual Return<void> flushLockedBuffer(
            void* buffer,
            std::function<void(Error, const hidl_handle&)> cb) = 0;
    virtual Return<void> rereadLockedBuffer(
            void* buffer,
            std::function<void(Error)> cb) = 0;
    virtual Return<void> isSupported(
            const BufferDescriptorInfo& description,
            std::function<void(Error, bool)> cb) = 0;
    virtual Return<void> get(
            void* buffer, const MetadataType& metadataType,
            std::function<void(Error, const hidl_vec<uint8_t>&)> cb) = 0;
    virtual Return<Error> set(
            void* buffer, const MetadataType& metadataType,
            const hidl_vec<uint8_t>& metadata) = 0;
    virtual Return<void> getFromBufferDescriptorInfo(
            const BufferDescriptorInfo& description,
            const MetadataType& metadataType,
            std::function<void(Error, const hidl_vec<uint8_t>&)> cb) = 0;
    virtual Return<void> listSupportedMetadataTypes(
            std::function<void(Error, const hidl_vec<MetadataTypeDescription>&)> cb) = 0;
    virtual Return<void> dumpBuffer(
            void* buffer,
            std::function<void(Error, const BufferDump&)> cb) = 0;
    virtual Return<void> dumpBuffers(
            std::function<void(Error, const hidl_vec<BufferDump>&)> cb) = 0;
    virtual Return<void> getReservedRegion(
            void* buffer,
            std::function<void(Error, void*, uint64_t)> cb) = 0;
};

}  // namespace hardware::graphics::mapper::V4_0

}  // namespace android

static_assert(sizeof(android::hardware::hidl_string) == 16, "hidl_string");
static_assert(sizeof(android::hardware::hidl_vec<uint8_t>) == 16, "hidl_vec");
static_assert(sizeof(android::hardware::hidl_handle) == 16, "hidl_handle");
static_assert(sizeof(android::hardware::Status) == 32, "Status");
static_assert(sizeof(android::hardware::Return<void>) == 32, "Return<void>");
static_assert(sizeof(android::hardware::graphics::mapper::V4_0::IMapper::BufferDescriptorInfo) == 48,
              "BufferDescriptorInfo");
static_assert(sizeof(android::hardware::graphics::mapper::V4_0::IMapper::MetadataType) == 24,
              "MetadataType");
