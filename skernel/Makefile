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
