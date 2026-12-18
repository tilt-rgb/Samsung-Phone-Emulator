/* P6 bootanimation stub libraries.
 *
 * The guest Samsung bootanimation binary DT_NEEDEDs libmedia,
 * libandroid, libandroidfw, libhwui, libGLESv1_CM, libtinyalsa and
 * libjnigraphics, but imports no symbols from the first six (proved
 * by dynsym audit of the SM-S911B binary: its 114 imports come from
 * libbinder/libgui/libui/libutils/libQmageDecoder/libsecaudioinfo/
 * liblog/libcutils/libbase/libc++/libc). Their real closure is
 * ~75 MiB (hwui/Skia/media) and their constructors would look for
 * fonts/framework-res/EGL drivers that do not exist in the sandbox.
 * So each is replaced by this stub built with the matching SONAME.
 *
 * libjnigraphics is the exception: libQmageDecoder imports
 * AndroidBitmap_lockPixels/unlockPixels. QMG decode into a Surface
 * lock buffer does not go through AndroidBitmap (that path is for
 * Bitmap objects); if it ever calls these, fail loudly via log and
 * return an error instead of silently corrupting. */
#include <stddef.h>

extern int __android_log_print(int prio, const char *tag,
                               const char *fmt, ...);

__attribute__((visibility("default")))
int AndroidBitmap_lockPixels(void *env, void *bitmap, void **addrPtr) {
    (void)env; (void)bitmap;
    __android_log_print(6 /*ANDROID_LOG_ERROR*/, "skernel-stub",
                        "AndroidBitmap_lockPixels called on stub "
                        "libjnigraphics");
    if (addrPtr) *addrPtr = NULL;
    return -1;
}

__attribute__((visibility("default")))
int AndroidBitmap_unlockPixels(void *env, void *bitmap) {
    (void)env; (void)bitmap;
    __android_log_print(6 /*ANDROID_LOG_ERROR*/, "skernel-stub",
                        "AndroidBitmap_unlockPixels called on stub "
                        "libjnigraphics");
    return -1;
}
