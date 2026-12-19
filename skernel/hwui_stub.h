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
    /* fix80: generic dummies rotate in the low 16MB only; the
     * 16MB..48MB band is the Font region (offset-encoded packed
     * style, see font_alloc_packed) and must never be handed out
     * (and zeroed) by an unrelated dummy allocation. */
    off %= (16L << 20) - 256;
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
/* fix80: device log fix79 proved the slot storage does NOT read
 * back in guest: only two nBuild ran (weight=100, weight=200,
 * both Roboto-Regular, axes=0) before addFont threw duplicate
 * weight=400/slant=0 -- i.e. nGetPackedStyle fell back to 400
 * for both and builder axis count read 0, while path/buffer
 * slots (4/3) read back fine in the same toString. Dex-proven
 * flow is standard AOSP: SystemFonts.createFontFamily sets
 * weight/slant/ttcIndex + setFontVariationSettings(String from
 * FontConfig$Font, built by FontListParser from <axis> tags);
 * Font$Builder.build() skips analyzeStyle (weight/slant set),
 * calls nInitBuilder, nAddAxis(JIF) per axis, then
 * nBuild(J,ByteBuffer,String,String,I,Z,I). Guest fonts.xml
 * sans-serif: 18 entries, weights 100..900 normal+italic, all
 * Roboto-Regular, axes ital/wdth=100/wght=<weight> -- NO two
 * 400/0 entries; identifier weight|slant<<16 cannot collide
 * on a real device. So identity must not depend on arena slot
 * readback alone: Font objects are allocated in a dedicated
 * arena band whose OFFSET encodes packed style
 * (index=(slant?1000:0)+weight-1, 64 slots per style), and
 * nGetPackedStyle decodes the offset first. Axes additionally
 * go to a side table keyed by builder/font offset, consulted
 * whenever slot 8 reads 0. Diagnostics log nInitBuilder /
 * nAddAxis / nBuild / nGetPackedStyle with offsets so the next
 * log proves which storage path the guest actually honors. */
#define FONT_REGION_BASE (16L << 20)
#define FONT_REGION_STRIDE (16L << 10) /* 64 slots x 256B */
static long font_alloc_seq;
static long font_packed_from_off(long off) {
    long rel = off - FONT_REGION_BASE;
    if (rel < 0 || rel >= 2000L * FONT_REGION_STRIDE) return 0;
    long idx = rel / FONT_REGION_STRIDE;
    long weight = (idx % 1000) + 1;
    long slant = idx / 1000;
    return weight | (slant ? 0x10000 : 0);
}
static long* font_alloc_packed(int weight, int slant) {
    if (weight < 1 || weight > 1000) weight = 400;
    long idx = (slant ? 1000 : 0) + (weight - 1);
    long seq = __atomic_fetch_add(&font_alloc_seq, 1, __ATOMIC_RELAXED);
    long off = FONT_REGION_BASE + idx * FONT_REGION_STRIDE +
               (seq % 64) * 256;
    void** obj = (void**)(dummy_arena + off);
    obj[0] = dummy_vtable;
    obj[1] = (void*)(long)0x10000000;
    for (int i = 2; i < 25; i++) obj[i] = 0;
    ((long*)obj)[2] = weight | (slant ? 0x10000 : 0);
    return (long*)obj;
}
/* axes side table: [key_off, count, pairs...] per bucket */
#define FONT_AXES_BUCKETS 4096
static long font_axes_side[FONT_AXES_BUCKETS][2 + FONT_MAX_AXES];
static long* font_axes_bucket(long off, int create) {
    long* b = font_axes_side[(off / 256) & (FONT_AXES_BUCKETS - 1)];
    if (b[0] != off + 1) {
        if (!create) return 0;
        b[0] = off + 1;
        b[1] = 0;
    }
    return b;
}
static void font_axes_side_add(long off, long pair) {
    long* b = font_axes_bucket(off, 1);
    if (b[1] < FONT_MAX_AXES) b[2 + b[1]++] = pair;
}
static long font_axes_side_count(long off) {
    long* b = font_axes_bucket(off, 0);
    return b ? b[1] : 0;
}
static long font_obj_with_packed(int weight, int slant, void* buffer_global) {
    long* obj = font_alloc_packed(weight, slant);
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
    if (n <= 0) {
        /* fix80: slot count read 0 in guest; side table by offset */
        long off = (long)((char*)src - dummy_arena);
        long* b = font_axes_bucket(off, 0);
        if (b && b[1] > 0) {
            long m = b[1] > FONT_MAX_AXES ? FONT_MAX_AXES : b[1];
            dst[8] = m;
            for (long i = 0; i < m; i++) dst[9 + i] = b[2 + i];
            long doff = (long)((char*)dst - dummy_arena);
            long* db = font_axes_bucket(doff, 1);
            db[1] = m;
            for (long i = 0; i < m; i++) db[2 + i] = b[2 + i];
        }
        return;
    }
    if (n < 0) n = 0;
    if (n > FONT_MAX_AXES) n = FONT_MAX_AXES;
    dst[8] = n;
    for (long i = 0; i < n; i++) dst[9 + i] = src[9 + i];
    /* fix80: always mirror into the side table by dst offset */
    long doff = (long)((char*)dst - dummy_arena);
    long* db = font_axes_bucket(doff, 1);
    db[1] = n;
    for (long i = 0; i < n; i++) db[2 + i] = src[9 + i];
}
static long font_init_log_count;
static long font_builder_ninit(void* env, void* clazz) {
    (void)env; (void)clazz;
    long ptr = (long)dummy_obj();
    long n = __atomic_fetch_add(&font_init_log_count, 1, __ATOMIC_RELAXED);
    if (n < 24) {
        log_str("skernel-hwui: font nInitBuilder fix80 #");
        log_int(n);
        log_str(" builder_off=");
        log_int(ptr - (long)dummy_arena);
        log_str("\n");
    }
    return ptr;
}
static void font_builder_naddaxis(void* env, void* clazz, long builder,
                                  int tag, float value) {
    (void)env; (void)clazz;
    long* obj = font_slots(builder);
    union { float f; unsigned int u; } v;
    v.f = value;
    long pair = ((long)(unsigned int)tag << 32) | v.u;
    long boff = builder - (long)dummy_arena;
    /* fix80: side table first (slot readback proved unreliable) */
    font_axes_side_add(boff, pair);
    long n = obj ? obj[8] : -1;
    if (obj && n >= 0 && n < FONT_MAX_AXES) {
        obj[9 + n] = pair;
        obj[8] = n + 1;
    }
    static long font_axis_log_count;
    long ln = __atomic_fetch_add(&font_axis_log_count, 1, __ATOMIC_RELAXED);
    if (ln < 72) {
        char t[5];
        t[0] = (char)(tag >> 24); t[1] = (char)(tag >> 16);
        t[2] = (char)(tag >> 8); t[3] = (char)tag; t[4] = 0;
        log_str("skernel-hwui: font nAddAxis fix80 #");
        log_int(ln);
        log_str(" builder_off="); log_int(boff);
        log_str(" tag="); log_str(t);
        log_str(" valbits="); log_int(v.u);
        log_str(" slot_count_before="); log_int(n);
        log_str(" side_count="); log_int(font_axes_side_count(boff));
        log_str("\n");
    }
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
    /* fix80 diagnostic: first 96 builds, with builder/font
     * offsets and both axis counts (slot vs side table). */
    long n = __atomic_fetch_add(&font_build_log_count, 1, __ATOMIC_RELAXED);
    if (n < 96) {
        log_str("skernel-hwui: font nBuild fix80 #");
        log_int(n);
        log_str(" weight="); log_int(weight);
        log_str(" slant="); log_int(slant);
        log_str(" axes="); log_int(obj[8]);
        log_str(" builder_off="); log_int(builder - (long)dummy_arena);
        log_str(" builder_side_axes=");
        log_int(font_axes_side_count(builder - (long)dummy_arena));
        log_str(" font_off="); log_int(ptr - (long)dummy_arena);
        log_str(" slot2="); log_int(obj[2]);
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
    long off = ptr - (long)dummy_arena;
    long decoded = font_packed_from_off(off);
    long* obj = font_slots(ptr);
    long slot2 = obj ? obj[2] : -1;
    long ret = decoded ? decoded
               : (slot2 & 0xFFFF) ? slot2 : 400;
    static long font_packed_log_count;
    long n = __atomic_fetch_add(&font_packed_log_count, 1, __ATOMIC_RELAXED);
    if (n < 96) {
        log_str("skernel-hwui: font nGetPackedStyle fix80 #");
        log_int(n);
        log_str(" font_off="); log_int(off);
        log_str(" slot2="); log_int(slot2);
        log_str(" decoded="); log_int(decoded);
        log_str(" ret="); log_int(ret);
        log_str("\n");
    }
    return (int)ret;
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
    long n = obj ? obj[8] : 0;
    if (n <= 0) /* fix80 side-table fallback */
        n = font_axes_side_count(ptr - (long)dummy_arena);
    if (n < 0) n = 0;
    if (n > FONT_MAX_AXES) n = FONT_MAX_AXES;
    return (int)n;
}
static long font_axis_info(void* env, void* clazz, long ptr, int index) {
    (void)env; (void)clazz;
    long* obj = font_slots(ptr);
    if (index < 0 || index >= FONT_MAX_AXES) return 0;
    if (obj && obj[8] > index) return obj[9 + index];
    long* b = font_axes_bucket(ptr - (long)dummy_arena, 0);
    if (b && b[1] > index) return b[2 + index];
    return obj ? obj[9 + index] : 0;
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
