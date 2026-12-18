CC ?= cc
# -fno-stack-protector: SIGSYS exec handler runs with guest TLS,
# stack canary would read the wrong TLS slot.
CFLAGS ?= -O2 -Wall -Wextra -std=c11 -fno-stack-protector

all: skernel

skernel: skernel.c
	$(CC) $(CFLAGS) -o $@ $<

# aarch64 static binary for the Edge 70 (adb /data/local/tmp test).
# Static so it does not depend on the host bionic/glibc at all.
# MUST be -static-pie, not -static: a plain static ET_EXEC skernel
# loads at 0x400000 in every guest process (fork inherits it), so a
# static ET_EXEC guest (binder_test) exec'ing at its fixed 0x400000
# collided MAP_FIXED_NOREPLACE -> EEXIST "File exists", exit 126
# (P3 on-device). static-pie loads at a randomized high VA.
skernel-aarch64: skernel.c
	aarch64-linux-gnu-gcc $(CFLAGS) -static-pie -o $@ $<

# Raw-protocol binder shim test (guest program; static).
binder_test: binder_test.c
	$(CC) -O2 -Wall -Wextra -std=c11 -static -pthread -o $@ $<

binder_test-aarch64: binder_test.c
	aarch64-linux-gnu-gcc -O2 -Wall -Wextra -std=c11 -static -pthread -o $@ $<

clean:
	rm -f skernel skernel-aarch64 binder_test binder_test-aarch64

.PHONY: all clean

# musl build for app domain (P4a): glibc static-pie startup calls
# set_robust_list/rseq, trapped SIGSYS by Android app seccomp filter.
# Needs musl sysroot + gcc lib dir from aarch64-linux-musl-cross:
#   make skernel-musl MUSL_SYSROOT=.../aarch64-linux-musl \
#        MUSL_GCCLIB=.../lib/gcc/aarch64-linux-musl/11.2.1
skernel-musl: skernel.c
	clang --target=aarch64-linux-musl --sysroot=$(MUSL_SYSROOT) \
	    -B$(MUSL_GCCLIB) -L$(MUSL_GCCLIB) -fuse-ld=lld \
	    $(CFLAGS) -static-pie -o $@ $<

# Guest test binaries must also be musl for app domain: binder_test
# was glibc static and died SIGSYS mid-test in the P4a APK (leaving
# test.echo registered), even though it passed via adb shell.
binder_test-musl: binder_test.c
	clang --target=aarch64-linux-musl --sysroot=$(MUSL_SYSROOT) \
	    -B$(MUSL_GCCLIB) -L$(MUSL_GCCLIB) -fuse-ld=lld \
	    -O2 -Wall -Wextra -std=c11 -fno-stack-protector \
	    -static-pie -pthread -o $@ $<

frame_test-musl: frame_test.c binder_test.c
	clang --target=aarch64-linux-musl --sysroot=$(MUSL_SYSROOT) \
	    -B$(MUSL_GCCLIB) -L$(MUSL_GCCLIB) -fuse-ld=lld \
	    -O2 -Wall -Wextra -std=c11 -fno-stack-protector \
	    -static-pie -pthread -o $@ frame_test.c

frame_test: frame_test.c binder_test.c
	$(CC) -O2 -Wall -Wextra -std=c11 -fno-stack-protector \
	    -static-pie -pthread -o $@ frame_test.c

# P5a guest C++ binaries: fake gralloc mapper + real libgui client.
# They link against guest (Samsung A14) libraries by path -- build
# time only, guest libs are never committed. Needs libc++ headers
# (llvm-project libcxx/include + libcxxabi/include, tag llvmorg-18)
# and musl headers for C declarations:
#   make fake_mapper libgui_test \
#     LIBCXX_INC=.../libcxx/include LIBCXXABI_INC=.../libcxxabi/include \
#     MUSL_INC=.../aarch64-linux-musl/include \
#     GUEST_LIB64=.../super_dump/system/system/lib64 \
#     GUEST_LIB64_REAL=.../rootfs/system/lib64
# GUEST_LIB64_REAL first: super_dump libc.so/libdl.so are symlinks
# into the runtime APEX (broken on host); rootfs copies are real.
GUEST_CXXFLAGS = -x c++ --target=aarch64-linux-android -nostdinc \
    -nostdinc++ -Icxxinc -I$(LIBCXX_INC) -I$(LIBCXXABI_INC) \
    -isystem $(MUSL_INC) -fno-exceptions -fno-rtti \
    -fno-stack-protector -std=c++17 -fPIC -O2 -Wall

fake_mapper: fake_mapper.cpp guest_abi.h
	clang $(GUEST_CXXFLAGS) -c fake_mapper.cpp -o fake_mapper.o
	clang --target=aarch64-linux-android -nostdlib -fuse-ld=lld \
	    -shared -o android.hardware.graphics.mapper@4.0-impl-skernel.so \
	    fake_mapper.o -L$(GUEST_LIB64_REAL) -L$(GUEST_LIB64) \
	    -lutils -lc++ -lc -lm -ldl -Wl,--no-undefined \
	    -Wl,-soname,android.hardware.graphics.mapper@4.0-impl-skernel.so

libgui_test: libgui_test.cpp guest_abi.h
	clang $(GUEST_CXXFLAGS) -c libgui_test.cpp -o libgui_test.o
	clang --target=aarch64-linux-android -nostdlib -fuse-ld=lld \
	    -pie -o $@ libgui_test.o \
	    -L$(GUEST_LIB64_REAL) -L$(GUEST_LIB64) \
	    -lgui -lbinder -lui -lutils -lcutils -llog -lc++ -lc -lm -ldl

# P6 fake allocator: same guest-ABI build as fake_mapper.
fake_allocator: fake_allocator.cpp guest_abi.h
	clang $(GUEST_CXXFLAGS) -c fake_allocator.cpp -o fake_allocator.o
	clang --target=aarch64-linux-android -nostdlib -fuse-ld=lld \
	    -shared -o android.hardware.graphics.allocator@4.0-impl-skernel.so \
	    fake_allocator.o -L$(GUEST_LIB64_REAL) -L$(GUEST_LIB64) \
	    -lutils -lc++ -lc -lm -ldl -Wl,--no-undefined \
	    -Wl,-soname,android.hardware.graphics.allocator@4.0-impl-skernel.so

# P6 bootanimation stub libs: one source, many SONAMEs. The guest
# binary DT_NEEDEDs these but imports no symbols from them (except
# libjnigraphics AndroidBitmap_*, stubbed to fail loudly). Build
# each with e.g.:
#   make bootanim_stub STUB_SONAME=libhwui.so GUEST_LIB64_REAL=...
bootanim_stub: bootanim_stubs.c
	clang --target=aarch64-linux-android -nostdlib -fuse-ld=lld \
	    -shared -fPIC -O2 -o $(STUB_SONAME) bootanim_stubs.c \
	    -L$(GUEST_LIB64_REAL) -llog -Wl,--no-undefined \
	    -Wl,-soname,$(STUB_SONAME)
