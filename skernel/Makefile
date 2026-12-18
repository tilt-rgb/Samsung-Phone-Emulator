CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -std=c11

all: skernel

skernel: skernel.c
	$(CC) $(CFLAGS) -o $@ $<

# aarch64 static binary for the Edge 70 (adb /data/local/tmp test).
# Static so it does not depend on the host bionic/glibc at all.
skernel-aarch64: skernel.c
	aarch64-linux-gnu-gcc $(CFLAGS) -static -o $@ $<

clean:
	rm -f skernel skernel-aarch64

.PHONY: all clean
