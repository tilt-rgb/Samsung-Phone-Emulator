CC ?= cc
# -fno-stack-protector: SIGSYS exec handler runs with guest TLS,
# stack canary would read the wrong TLS slot.
CFLAGS ?= -O2 -Wall -Wextra -std=c11 -fno-stack-protector

all: skernel

skernel: skernel.c
	$(CC) $(CFLAGS) -o $@ $<

# aarch64 static binary for the Edge 70 (adb /data/local/tmp test).
# Static so it does not depend on the host bionic/glibc at all.
skernel-aarch64: skernel.c
	aarch64-linux-gnu-gcc $(CFLAGS) -static -o $@ $<

# Raw-protocol binder shim test (guest program; static).
binder_test: binder_test.c
	$(CC) -O2 -Wall -Wextra -std=c11 -static -o $@ $<

binder_test-aarch64: binder_test.c
	aarch64-linux-gnu-gcc -O2 -Wall -Wextra -std=c11 -static -o $@ $<

clean:
	rm -f skernel skernel-aarch64 binder_test binder_test-aarch64

.PHONY: all clean
