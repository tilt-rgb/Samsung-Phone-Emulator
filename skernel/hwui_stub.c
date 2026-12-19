/* Dummy libhwui entry points. See hwui_stub.h. */
#include "hwui_stub.h"
#include "hwui_stub_table.c"

static int register_one(void* env, const char* cls,
                        const JNINativeMethod* m, int n) {
    void* (*find_class)(void*, const char*) = jni_fn(env, JNI_FindClass);
    int (*register_natives)(void*, void*, const JNINativeMethod*, int) =
        jni_fn(env, JNI_RegisterNatives);
    void (*exception_clear)(void*) = jni_fn(env, JNI_ExceptionClear);
    void (*delete_local_ref)(void*, void*) = jni_fn(env, JNI_DeleteLocalRef);
    void* clazz = find_class(env, cls);
    if (!clazz) {
        exception_clear(env);
        return -1;
    }
    int rc = register_natives(env, clazz, m, n);
    if (rc != 0) exception_clear(env);
    delete_local_ref(env, clazz);
    return rc;
}

int register_android_graphics_classes(void* env) {
    int ok = 0, skipped = 0;
    for (int i = 0; i < graphics_classes_count; i++) {
        if (register_one(env, graphics_classes[i].cls,
                         graphics_classes[i].m, graphics_classes[i].n) == 0)
            ok++;
        else
            skipped++;
    }
    log_str("skernel-hwui: registered ");
    log_int(ok);
    log_str(" graphics classes, ");
    log_int(graphics_methods_count);
    log_str(" methods, skipped ");
    log_int(skipped);
    log_str("\n");
    return 0;
}

int register_android_graphics_GraphicsStatsService(void* env) {
    register_one(env, "android/graphics/GraphicsStatsService",
                 stats_methods, stats_methods_count);
    return 0;
}

int init_android_graphics(void* env) { (void)env; return 0; }
void zygote_preload_graphics(void) {}
int hwui_uses_vulkan(void) { return 0; }

/* A* C API surface other rootfs libs link against (was asm return-0). */
void* ACanvas_createCanvas(void) { return dummy_obj(); }
void* APaint_createPaint(void) { return dummy_obj(); }
void* AMatrix_newInstance(void) { return dummy_obj(); }
void* ARegionIterator_acquireIterator(void) { return dummy_obj(); }
void* ABitmap_acquireBitmapFromJava(void) { return dummy_obj(); }
int ABitmap_acquireRef(void) { return 0; }
int ABitmap_copy(void) { return 0; }
int ABitmap_getInfo(void) { return 0; }
int ABitmap_getPixels(void) { return 0; }
int ABitmap_notifyPixelsChanged(void) { return 0; }
int ABitmap_releaseRef(void) { return 0; }
int ABitmapConfig_getConfigFromFormat(void) { return 0; }
int ACanvas_clipRect(void) { return 0; }
int ACanvas_destroyCanvas(void) { return 0; }
int ACanvas_drawBitmap(void) { return 0; }
int ACanvas_drawRect(void) { return 0; }
int ACanvas_getNativeHandleFromJava(void) { return 0; }
int ACanvas_isSupportedPixelFormat(void) { return 0; }
int ACanvas_setBuffer(void) { return 0; }
int AMatrix_getContents(void) { return 0; }
int APaint_destroyPaint(void) { return 0; }
int APaint_setBlendMode(void) { return 0; }
int ARegionIterator_getRect(void) { return 0; }
int ARegionIterator_getTotalBounds(void) { return 0; }
int ARegionIterator_isComplex(void) { return 0; }
int ARegionIterator_isDone(void) { return 0; }
int ARegionIterator_next(void) { return 0; }
int ARegionIterator_releaseIterator(void) { return 0; }
