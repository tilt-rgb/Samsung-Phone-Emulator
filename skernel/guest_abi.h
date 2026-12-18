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
//  - IMapper 4.0 vtable (fix9, proven against guest libhidlbase /
//    mapper@4.0 / libui disassembly + vtable relocations): IBase
//    inherits RefBase VIRTUALLY, so RefBase virtuals live in a
//    secondary vtable and the primary vtable is:
//      0 isRemote, 1 interfaceChain, 2 debug, 3 interfaceDescriptor,
//      4 getHashChain, 5 setHALInstrumentation, 6 linkToDeath,
//      7 ping, 8 getDebugInfo, 9 notifySyspropsChanged,
//      10 unlinkToDeath, 11/12 ~IBase, 13 createDescriptor,
//      14 importBuffer, 15 freeBuffer, 16 validateBufferSize,
//      17 getTransportSize, 18 lock, 19 unlock, 20 flushLockedBuffer,
//      21 rereadLockedBuffer, 22 isSupported, 23 get, 24 set,
//      25 getFromBufferDescriptorInfo, 26 listSupportedMetadataTypes,
//      27 dumpBuffer, 28 dumpBuffers, 29 getReservedRegion.
//    The earlier non-virtual-RefBase layout put ~FakeMapper at
//    slot 0/1, so canCastInterface's interfaceChain call (slot 1)
//    invoked the deleting destructor -> SIGSEGV after
//    HIDL_FETCH_IMapper (fix8 on-device). Virtual-base offset is
//    read by guest sp<> incStrong from vtable[-24]; declaring the
//    virtual inheritance makes the compiler emit it correctly.
//    IBase non-virtual part is 24 bytes (vptr + 2 members, matching
//    QtiMapper ctor zeroing +8/+16 with RefBase vbase after).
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

namespace hardware {
// Real mangling: android::hardware::hidl_death_recipient.
class hidl_death_recipient : public virtual RefBase {
public:
    virtual void serviceDied(uint64_t cookie);
    virtual ~hidl_death_recipient();
};
}  // namespace hardware

namespace hidl::base::V1_0 {

struct DebugInfo {
    int32_t pid;
    uint64_t ptr;
    int32_t arch;
    int32_t pad;
};

// Order is load-bearing (see header comment): isRemote first,
// destructor AFTER the IBase methods (slots 11/12), RefBase as a
// virtual base so its virtuals go to the secondary vtable.
class IBase : public virtual RefBase {
public:
    virtual bool isRemote() const { return false; }
    virtual hardware::Return<void> interfaceChain(
            std::function<void(const hardware::hidl_vec<hardware::hidl_string>&)> cb) = 0;
    virtual hardware::Return<void> debug(
            const hardware::hidl_handle& fd,
            const hardware::hidl_vec<hardware::hidl_string>& options) = 0;
    virtual hardware::Return<void> interfaceDescriptor(
            std::function<void(const hardware::hidl_string&)> cb) = 0;
    virtual hardware::Return<void> getHashChain(
            std::function<void(const hardware::hidl_vec<hardware::hidl_array<uint8_t, 32>>&)> cb) = 0;
    virtual hardware::Return<void> setHALInstrumentation() = 0;
    virtual hardware::Return<bool> linkToDeath(
            const sp<hardware::hidl_death_recipient>& recipient,
            uint64_t cookie) = 0;
    virtual hardware::Return<void> ping() = 0;
    virtual hardware::Return<void> getDebugInfo(
            std::function<void(const DebugInfo&)> cb) = 0;
    virtual hardware::Return<void> notifySyspropsChanged() = 0;
    virtual hardware::Return<bool> unlinkToDeath(
            const sp<hardware::hidl_death_recipient>& recipient) = 0;
    virtual ~IBase();
private:
    // IBase members in the real generated header (cached-binder /
    // instrumentation state); only the size/offsets matter here.
    void* mPad[2] = {nullptr, nullptr};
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

namespace hardware::graphics::allocator::V4_0 {

// IAllocator 4.0 (P6 BLAST allocation). Guest libui
// Gralloc4Allocator ctor calls IAllocator::getService("default",
// false); allocate is vtable slot 13 (offset +104), right after
// the IBase methods/destructors -- proved at the HIDL call site
// in Gralloc4Allocator::allocate (libui+0x379bc). Callback order
// is (Error, stride, handles), NOT (Error, handles, stride).
// The guest iterates exactly the requested count of handles with
// no size check, so an implementation must return exactly count
// handles on success or fail the whole allocation.
class IAllocator : public hidl::base::V1_0::IBase {
public:
    ~IAllocator() override;
    virtual Return<void> allocate(
            const hidl_vec<uint8_t>& descriptor, uint32_t count,
            std::function<void(
                    hardware::graphics::mapper::V4_0::Error,
                    uint32_t stride,
                    const hidl_vec<hidl_handle>& handles)> cb) = 0;
};

}  // namespace hardware::graphics::allocator::V4_0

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
