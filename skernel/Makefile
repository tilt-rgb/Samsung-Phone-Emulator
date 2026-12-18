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
