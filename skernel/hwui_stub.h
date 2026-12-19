/* Dummy libhwui: generic android.graphics JNI natives for zygote preload.
 * Nostdlib, no DT_NEEDED (guest linker loads it like the old asm stub).
 * Real libhwui pulls a 204-lib/75MB closure (pdfium/stagefright/vulkan);
 * preloadDrawables only needs Paint/Path/Matrix/... natives to exist and
 * return harmless values. Real rendering still needs the real libhwui.
 */
#ifndef SKERNEL_HWUI_STUB_H
#define SKERNEL_HWUI_STUB_H

typedef struct { const char* name; const char* signature; void* fnPtr; }
    JNINativeMethod;

/* JNI vtable indices (jni.h JNINativeInterface order, verified). */
#define JNI_FindClass        6
#define JNI_ExceptionClear   17
#define JNI_NewGlobalRef     21
#define JNI_DeleteLocalRef   23
#define JNI_NewLocalRef      25
#define JNI_NewDirectByteBuffer 229
#define JNI_NewStringUTF     167
#define JNI_GetStringUTFChars 169
#define JNI_ReleaseStringUTFChars 170
#define JNI_NewByteArray     176
#define JNI_NewIntArray      179
#define JNI_NewLongArray     180
#define JNI_NewFloatArray    181
#define JNI_RegisterNatives  215

static void* jni_fn(void* env, int idx) {
    void** vtable = *(void***)env;
    return vtable[idx];
}

/* --- raw write(2) for one diagnostic line --- */
static long sys_write(const char* s, long n) {
    register long x8 __asm__("x8") = 64; /* __NR_write */
    register long x0 __asm__("x0") = 2;
    register const char* x1 __asm__("x1") = s;
    register long x2 __asm__("x2") = n;
    __asm__ volatile("svc 0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2)
                     : "memory");
    return x0;
}
static void log_str(const char* s) {
    long n = 0;
    while (s[n]) n++;
    sys_write(s, n);
}
static void log_int(long v) {
    char buf[24];
    int i = 23;
    buf[i] = 0;
    if (v == 0) buf[--i] = '0';
    while (v > 0) { buf[--i] = '0' + (v % 10); v /= 10; }
    log_str(buf + i);
}

/* compiler may emit these even nostdlib */
void* memset(void* d, int c, unsigned long n) {
    unsigned char* p = d;
    while (n--) *p++ = (unsigned char)c;
    return d;
}
void* memcpy(void* d, const void* s, unsigned long n) {
    unsigned char* p = d;
    const unsigned char* q = s;
    while (n--) *p++ = *q++;
    return d;
}

/* --- dummy native objects: arena, never freed ---
 * Must look like a RefBase: Java wraps Bitmap etc. in
 * VirtualRefBasePtr, which incStrong/decStrong's the native ptr
 * (refcount at +8; on old==1 it calls vtable[1], the deleting
 * destructor). A zeroed dummy crashes there (fix46: nDecStrong
 * in libandroid_runtime, vtable null). So: vtable of no-ops and
 * a refcount that never reaches 1. */
static void noop_finalizer(void* p) { (void)p; }
static void* dummy_vtable[16] = {
    (void*)noop_finalizer, (void*)noop_finalizer,
    (void*)noop_finalizer, (void*)noop_finalizer,
    (void*)noop_finalizer, (void*)noop_finalizer,
    (void*)noop_finalizer, (void*)noop_finalizer,
    (void*)noop_finalizer, (void*)noop_finalizer,
    (void*)noop_finalizer, (void*)noop_finalizer,
    (void*)noop_finalizer, (void*)noop_finalizer,
    (void*)noop_finalizer, (void*)noop_finalizer,
};
/* fix79: 64MB VA (BSS, untouched pages cost 0). fix78 arena was 8MB
 * and its wrap reset off to 0 on EVERY later allocation (dummy_off
 * kept growing past the end), so after 32768 dummy objects every
 * native object aliased arena+0 -- all Fonts shared one native ptr,
 * packed style/buffer overwritten by the latest build. Wrap modulo
 * instead so allocations keep rotating through distinct slots. */
static char dummy_arena[64 << 20];
static long dummy_off;
static void* dummy_obj(void) {
    long off = __atomic_fetch_add(&dummy_off, 256, __ATOMIC_RELAXED);
    off %= (long)sizeof(dummy_arena) - 256;
    void** obj = (void**)(dummy_arena + off);
    obj[0] = dummy_vtable;
    obj[1] = (void*)(long)0x10000000; /* RefBase strong count */
    for (int i = 2; i < 16; i++) obj[i] = 0; /* no stale packed/buffer */
    return obj;
}

/* --- generic native implementations (extra args ignored) --- */
static void ret_void(void) {}
static int ret_true(void) { return 1; }
static int ret_false(void) { return 0; }
static int ret_zero(void) { return 0; }
static int ret_one(void) { return 1; }
static int ret_weight(void) { return 400; }

/* fix77: Font.getStyle() unpacks nGetPackedStyle (weight = packed &
 * 0xFFFF, italic = bit16; proven in guest framework dex
 * FontFileUtil.unpackWeight/unpackItalic). The generic ret_zero made
 * every Font weight 0 -> FontStyle ctor threw in
 * Typeface.loadPreinstalledSystemFontMap, killing system_server
 * (fix75/76; seeding font files could not help, the native is a
 * stub). Font$Builder.nBuild receives the real weight/slant the Java
 * side computed (args: builder, buffer, path, locale, weight, slant,
 * ttcIndex); stash packed style in the dummy object (slot 2, after
 * vtable+refcount) and return it from nGetPackedStyle. A fixed 400
 * would collide in FontFamily$Builder.addFont duplicate-style check
 * (sans-serif has 18 weight/slant combos). */
/* fix79: Font identity beyond packed style. Device log fix78:
 * "Font {path=null, style=weight=400/slant=0, axes=, buffer=
 * Roboto-Regular} has already been added" in FontFamily$Builder
 * .addFont <- SystemFonts.createFontFamily <- appendNamedFamilyList.
 * Dex-proven: makeStyleIdentifier is ONLY weight | slant<<16, and
 * no named family in guest fonts.xml has duplicate weight/slant
 * (sans-serif/condensed are 18 unique combos of Roboto-Regular
 * differing by wdth axis). So the collision is stub-side: axes
 * were dropped (nAddAxis ret_void, nGetAxisCount ret_zero), path
 * dropped (nGetFontPath empty -> path=null), sourceId always 0,
 * and the dummy arena wrap aliased every object to arena+0.
 * Fix: Font$Builder.nInitBuilder returns a dummy builder,
 * nAddAxis records (tag,value) pairs on it, nBuild copies axes +
 * path/locale global refs + ttcIndex + a unique sourceId into the
 * Font dummy; nGetAxisCount/nGetAxisInfo (long tag<<32|floatbits,
 * dex-proven in Font.getAxes), nGetFontPath, nGetLocaleList,
 * nGetIndex, nGetSourceId answer from the stored values.
 * Dummy slots: 2 packed style, 3 buffer global, 4 path global,
 * 5 locale global, 6 ttcIndex, 7 sourceId, 8 axis count,
 * 9..24 axis pairs (tag<<32 | float bits). */
#define FONT_MAX_AXES 16
static long font_source_counter;
static long* font_slots(long ptr) {
    long base = (long)dummy_arena;
    if (ptr >= base && ptr < base + (long)sizeof(dummy_arena))
        return (long*)ptr;
    return 0;
}
static long font_obj_with_packed(int weight, int slant, void* buffer_global) {
    long* obj = (long*)dummy_obj();
    if (weight < 1 || weight > 1000) weight = 400;
    obj[2] = weight | (slant ? 0x10000 : 0);
    obj[3] = (long)buffer_global;
    obj[7] = __atomic_fetch_add(&font_source_counter, 1, __ATOMIC_RELAXED) + 1;
    return (long)obj;
}
static void* font_buffer_global(long ptr) {
    long* obj = font_slots(ptr);
    return obj ? (void*)obj[3] : 0;
}
static void font_copy_axes(long* dst, long* src) {
    if (!src) return;
    long n = src[8];
    if (n < 0) n = 0;
    if (n > FONT_MAX_AXES) n = FONT_MAX_AXES;
    dst[8] = n;
    for (long i = 0; i < n; i++) dst[9 + i] = src[9 + i];
}
static long font_builder_ninit(void* env, void* clazz) {
    (void)env; (void)clazz;
    return (long)dummy_obj();
}
static void font_builder_naddaxis(void* env, void* clazz, long builder,
                                  int tag, float value) {
    (void)env; (void)clazz;
    long* obj = font_slots(builder);
    if (!obj) return;
    long n = obj[8];
    if (n < 0 || n >= FONT_MAX_AXES) return;
    union { float f; unsigned int u; } v;
    v.f = value;
    obj[9 + n] = ((long)(unsigned int)tag << 32) | v.u;
    obj[8] = n + 1;
}
/* fix78: Font.getBuffer() calls nNewByteBuffer(mNativePtr) and passes
 * the result as referent to NativeAllocationRegistry (dex-proven:
 * Font.getBuffer:554, via Font.toString in FontFamily$Builder.addFont
 * duplicate-style log). Generic ret_null threw IllegalArgumentException
 * "referent is null", killing system_server in loadPreinstalledSystem-
 * FontMap after fix77 fixed the weight. nBuild receives the real
 * mmap'ed ByteBuffer from Java; keep a global ref (local would die
 * with the JNI frame) in slot 3 and hand back a fresh local ref. */
static long font_build_log_count;
static long font_builder_nbuild(void* env, void* clazz, long builder,
                                void* buffer, void* path, void* locale,
                                int weight, int slant, int ttc) {
    (void)clazz;
    void* (*new_global)(void*, void*) = jni_fn(env, JNI_NewGlobalRef);
    void* global = buffer ? new_global(env, buffer) : 0;
    long ptr = font_obj_with_packed(weight, slant, global);
    long* obj = (long*)ptr;
    if (path) obj[4] = (long)new_global(env, path);
    if (locale) obj[5] = (long)new_global(env, locale);
    obj[6] = ttc;
    font_copy_axes(obj, font_slots(builder));
    /* fix79 diagnostic: first 48 builds name weight/slant/axes/path
     * so a duplicate-style death shows which family collided. */
    long n = __atomic_fetch_add(&font_build_log_count, 1, __ATOMIC_RELAXED);
    if (n < 48) {
        log_str("skernel-hwui: font nBuild fix79 #");
        log_int(n);
        log_str(" weight="); log_int(weight);
        log_str(" slant="); log_int(slant);
        log_str(" axes="); log_int(obj[8]);
        log_str(" off="); log_int(dummy_off);
        log_str(" path=");
        if (path) {
            const char* (*get_chars)(void*, void*, void*) =
                jni_fn(env, JNI_GetStringUTFChars);
            void (*rel_chars)(void*, void*, const char*) =
                jni_fn(env, JNI_ReleaseStringUTFChars);
            const char* chars = get_chars(env, path, 0);
            if (chars) { log_str(chars); rel_chars(env, path, chars); }
            else log_str("(null)");
        } else log_str("(null)");
        log_str("\n");
    }
    return ptr;
}
static long font_builder_nclone(void* env, void* clazz, long builder,
                                long src, int weight, int slant, int ttc) {
    (void)env; (void)clazz;
    long ptr = font_obj_with_packed(weight, slant, font_buffer_global(src));
    long* obj = (long*)ptr;
    long* s = font_slots(src);
    if (s) {
        obj[4] = s[4]; obj[5] = s[5];
        font_copy_axes(obj, s);
    }
    /* Builder axes (setFontVariationSettings on a cloned Font) win. */
    long* b = font_slots(builder);
    if (b && b[8] > 0) font_copy_axes(obj, b);
    obj[6] = ttc;
    return ptr;
}
static int font_packed_style(void* env, void* clazz, long ptr) {
    (void)env; (void)clazz;
    long* obj = font_slots(ptr);
    if (obj) {
        long packed = obj[2];
        if (packed & 0xFFFF) return (int)packed;
    }
    return 400;
}
static long font_clone_font(void* env, void* clazz, long ptr) {
    int packed = font_packed_style(env, clazz, ptr);
    long np = font_obj_with_packed(packed & 0xFFFF, packed & 0x10000,
                                   font_buffer_global(ptr));
    long* obj = (long*)np;
    long* s = font_slots(ptr);
    if (s) {
        obj[4] = s[4]; obj[5] = s[5]; obj[6] = s[6];
        font_copy_axes(obj, s);
    }
    return np;
}
static int font_axis_count(void* env, void* clazz, long ptr) {
    (void)env; (void)clazz;
    long* obj = font_slots(ptr);
    if (!obj) return 0;
    long n = obj[8];
    if (n < 0) n = 0;
    if (n > FONT_MAX_AXES) n = FONT_MAX_AXES;
    return (int)n;
}
static long font_axis_info(void* env, void* clazz, long ptr, int index) {
    (void)env; (void)clazz;
    long* obj = font_slots(ptr);
    if (!obj || index < 0 || index >= FONT_MAX_AXES) return 0;
    return obj[9 + index];
}
static void* font_string_slot(void* env, long ptr, int slot) {
    long* obj = font_slots(ptr);
    if (obj && obj[slot]) {
        void* (*new_local)(void*, void*) = jni_fn(env, JNI_NewLocalRef);
        void* local = new_local(env, (void*)obj[slot]);
        if (local) return local;
    }
    void* (*new_string)(void*, const char*) = jni_fn(env, JNI_NewStringUTF);
    return new_string(env, "");
}
static void* font_get_path(void* env, void* clazz, long ptr) {
    (void)clazz;
    return font_string_slot(env, ptr, 4);
}
static void* font_get_locale(void* env, void* clazz, long ptr) {
    (void)clazz;
    return font_string_slot(env, ptr, 5);
}
static int font_get_index(void* env, void* clazz, long ptr) {
    (void)env; (void)clazz;
    long* obj = font_slots(ptr);
    return obj ? (int)obj[6] : 0;
}
static int font_get_source_id(void* env, void* clazz, long ptr) {
    (void)env; (void)clazz;
    long* obj = font_slots(ptr);
    return obj ? (int)obj[7] : 0;
}
static void* font_new_byte_buffer(void* env, void* clazz, long ptr) {
    (void)clazz;
    void* global = font_buffer_global(ptr);
    if (global) {
        void* (*new_local)(void*, void*) = jni_fn(env, JNI_NewLocalRef);
        void* local = new_local(env, global);
        if (local) return local;
    }
    /* Fallback (font not built via nBuild): non-null direct buffer so
     * registerNativeAllocation never sees a null referent. */
    void* (*new_direct)(void*, void*, long) =
        jni_fn(env, JNI_NewDirectByteBuffer);
    return new_direct(env, dummy_arena, 16);
}
static long ret_dummy(void) { return (long)dummy_obj(); }
static long ret_finalizer(void) { return (long)(void*)noop_finalizer; }
static float ret_float0(void) { return 0.0f; }
static double ret_double0(void) { return 0.0; }
static void* ret_null(void) { return 0; }
static void* ret_empty_string(void* env) {
    void* (*fn)(void*, const char*) = jni_fn(env, JNI_NewStringUTF);
    return fn(env, "");
}
static void* ret_empty_byte_array(void* env) {
    void* (*fn)(void*, int) = jni_fn(env, JNI_NewByteArray);
    return fn(env, 0);
}
static void* ret_empty_int_array(void* env) {
    void* (*fn)(void*, int) = jni_fn(env, JNI_NewIntArray);
    return fn(env, 0);
}
static void* ret_empty_long_array(void* env) {
    void* (*fn)(void*, int) = jni_fn(env, JNI_NewLongArray);
    return fn(env, 0);
}
static void* ret_empty_float_array(void* env) {
    void* (*fn)(void*, int) = jni_fn(env, JNI_NewFloatArray);
    return fn(env, 0);
}

#endif
