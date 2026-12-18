# Android port — status and plan

This branch is the start of a port of
[reveny/Samsung-Phone-Emulator](https://github.com/reveny/Samsung-Phone-Emulator)
(Galaxy S23 / SM-S916B / `dm2q`, Snapdragon 8 Gen 2) from Apple-silicon macOS
to Android as the host. Upstream audited at commit `93ed5c9` (2026-12-18).

**Status: audit and plan only. Nothing boots on Android yet.** This document
records what was measured, what maps cleanly, and what the real blockers are,
so the work can proceed in verifiable milestones instead of guesses.

No Samsung or Qualcomm firmware is included or will be added; as upstream,
you supply your own legally obtained stock firmware package.

## What the upstream looks like

- 316 tracked files, ~148k lines of C++/ObjC++ under `src/`.
- The macOS-specific platform layer is well isolated in `src/Platform/`
  (~10.4k lines): Hypervisor.framework CPU backend (`HvfMac.cpp`,
  `Arm32Hvf.cpp`), Metal GPU backend (`GpuMetal.mm`, ~5.1k lines on its own),
  AppKit display/input, VideoToolbox host video, ARM32 JIT.
- The device/machine core (SoC peripherals, UFS, MDSS, GIC, QTEE/KeyMint
  models, Adreno PM4/IR3 front end, interpreter) is plain C++20.
- Measured portability: syntax-checking all 142 core `src/*.cpp` files with
  a Linux `g++ -std=c++20`, **128 compile clean as-is**. The 14 failures are
  small, mechanical macOS-isms:
  - `pthread_set_qos_class_self_np` / 1-arg `pthread_setname_np`
    (→ `pthread_setname_np(pthread_self(), …)`, drop QoS or use `sched_*`)
  - `SO_NOSIGPIPE` (→ `MSG_NOSIGNAL` on send)
  - `clock_gettime_nsec_np` / `CLOCK_UPTIME_RAW` (→ `clock_gettime`)
  - Apple `libcompression` LZ4 raw blocks in `Erofs.cpp`/`Snapshot.cpp`
    (→ vendored LZ4 block codec; format is raw LZ4 block, compatible)
  - `clonefile` / `F_PUNCHHOLE` in `Snapshot.cpp`
    (→ `copy_file_range` / `FICLONE`, `fallocate(FALLOC_FL_PUNCH_HOLE)`)
  - one missing `<algorithm>` include that libc++ provided transitively

So the core is not the problem. The platform backends and the host
requirements are.

## The hard parts, in order

### 1. CPU backend: Hypervisor.framework → KVM (the big one)

Stock firmware runs upstream with `--backend hvf --samsung-rkp --arm32
--cores 8`. The Samsung RKP model and ARM32-userspace interpretation are
currently hard-coupled to the HVF backend (`Machine::Initialise` rejects
both without it). An Android backend therefore has to provide, via KVM on
arm64, equivalents for what `HvfMac.cpp`/`Arm32Hvf.cpp` use:

- VM/vCPU creation, stage-2 memory mapping and protection changes
  (`hv_vm_map`/`hv_vm_protect` → `KVM_SET_USER_MEMORY_REGION`, read-only
  regions and region removal for RKP traps)
- vCPU run loop and exit decoding (MMIO, sysreg, SMC/HVC, debug)
- GICv3 (`hv_gic_*` → KVM in-kernel VGICv3 device) — note upstream also has
  its own GIC model for the interpreter path; which one the KVM backend
  should use is an open design question
- sysreg get/set (`KVM_GET_ONE_REG`/`KVM_SET_ONE_REG`), virtual timer offset
- debug register/exception trapping used to intercept ARM32 userspace
  (→ `KVM_SET_GUEST_DEBUG` breakpoints, to be validated)

Host access is the other half of this problem: an ordinary Android app
(`untrusted_app`) cannot open `/dev/kvm` (SELinux), and AVF/pKVM is only
present on a small set of devices (Pixels) with privileged APIs. Realistic
host options, best first:

1. Rooted arm64 device with a kernel that exposes KVM to userspace
   (custom kernel / nVHE mode where applicable), emulator run as root or
   with a Magisk/SELinux policy grant for `/dev/kvm`.
2. AVF device (Pixel with pKVM) — but AVF's API manages whole VMs through
   crosvm; it does not give this emulator the per-exit control the RKP/ARM32
   interception needs, so this is likely a dead end for stock firmware.
3. The built-in A64 interpreter backend (exists upstream) — no hypervisor
   needed, but stock One UI under a single-threaded interpreter with the
   RKP/ARM32 coupling removed is a research project, and performance would
   be orders of magnitude below usable. Useful only as a bring-up/debug
   path for kernel-only boots.

### 2. Host RAM and storage

Upstream defaults: 8 GiB guest RAM, 8 guest cores for stock, host Mac with
16 GB+. The guest disk image built from a stock firmware package is tens of
GB. A realistic Android host needs **12–16 GB RAM** and fast UFS storage;
4–6 GB phones (e.g. Snapdragon 680 / Exynos 1280 class) cannot host this
guest regardless of the CPU backend.

### 3. GPU: Metal → software first, Vulkan later

`GpuMetal.mm` (~5.1k lines) translates Adreno PM4/IR3 work to Metal/MSL.
Upstream already has a software rasteriser and the Metal backend is opt-in
via `DM2Q_GPU_BACKEND=metal`; with it off, draws fall back to software. The
port therefore starts with a stub `GpuMetal` namespace that reports
unavailable (software rendering, slow but functional for boot), and a
Vulkan backend (IR3 → SPIR-V) is a later milestone, not a boot blocker.

### 4. Display, input, video

- AppKit window/input (`MacDisplay.mm`, `MacInput.mm`) → Android
  `SurfaceView`/`ANativeWindow` blit of the scanout framebuffer, touch and
  power/volume keys forwarded to the existing touchscreen/SPMI models.
- VideoToolbox (`HostVideoMac.cpp`) → stub first (guest video decode
  degraded), MediaCodec NDK (`AMediaCodec`) later.
- Host scaling (`HostGpu`) → CPU scale or GLES/Vulkan blit.
- APFS copy-on-write disk clone in the launcher → plain copy or
  `FICLONE` where the filesystem supports it.

### 5. App packaging

Native code ships as an arm64-v8a `.so` in an APK (executable code cannot
live in app-writable storage), firmware inputs and the disk image live in
app-specific storage, and the KVM path additionally needs the root/SELinux
arrangement from (1). A headless native binary driven over adb is the
bring-up vehicle before any APK UI exists.

## Milestones

- [x] **M0 — audit** (this document): upstream structure, portability
  measurement, blocker list.
- [ ] **M1 — core builds for Android**: NDK arm64 build of the core with the
  mechanical fixes above and stub platform backends (no HVF, no Metal, no
  window); headless interpreter boot of a kernel+dtb as the smoke test.
- [ ] **M2 — KVM backend**: 1 vCPU, memory regions, MMIO exits, VGICv3,
  sysregs, timer; kernel reaches userspace on a rooted KVM host.
- [ ] **M3 — RKP + ARM32 on KVM**: stage-2 protection traps and debug
  interception; 8 cores; stock firmware reaches the setup wizard headless
  (software GPU).
- [ ] **M4 — Android app shell**: SurfaceView display, touch/keys, firmware
  import, disk management.
- [ ] **M5 — Vulkan GPU backend** and MediaCodec host video.

## Target host: Motorola Edge 70, 8 GB RAM

The intended host is a Motorola Edge 70 (Snapdragon 7 Gen 4, 1× Cortex-A720
@ 2.8 GHz + 4× A720 @ 2.4 GHz + 3× Cortex-A520, Adreno 722, Android 16,
UFS 3.1) in the 8 GB RAM variant. Assessment:

- **CPU**: arm64 with modern cores, so a KVM backend runs guest code
  natively; expect well below Snapdragon 8 Gen 2 speed and thermal limits
  from the thin chassis under sustained 8-vCPU load. Guest-visible ID
  registers/feature differences vs SM8550 are handled by the existing
  sysreg trapping.
- **RAM is the tight constraint**: 8 GB total cannot hold an 8 GiB guest
  plus host Android. Guest RAM is `mmap(MAP_NORESERVE)`, so allocation is
  overcommitted and only touched pages count, but the One UI working set
  plus host system will exceed physical RAM. The plan is a reduced guest
  (`--ram` is already configurable upstream; try 4–5 GiB first and check
  the DTB memory-bank patching and Samsung low-memory behavior), zram/swap
  headroom, and running the emulator protected from the host LMK
  (root, `oom_score_adj`). "RAM Boost" style virtual RAM is swap, not
  physical memory, and does not change this math.
- **KVM access**: to be verified on the device (`/dev/kvm` presence,
  kernel config, virtualization feature). This unit is confirmed fully
  stock with a locked bootloader (2026-12-18), so today no app or shell
  process on it can be assumed to open `/dev/kvm`. Motorola has an official
  bootloader-unlock program for eligible retail models, which would make
  the root + SELinux-policy route for `/dev/kvm` possible. Unlocking wipes
  the device and affects warranty/Play Integrity/banking apps, so it is a
  deliberate decision, not a default step — and it should only be taken
  after the non-destructive adb checks confirm the kernel actually exposes
  KVM. M1 (NDK core build with stubs, interpreter smoke test) does not
  need unlock or root and can proceed either way; M2+ (KVM backend, stock
  firmware) is gated on unlock+root unless the adb checks reveal a usable
  AVF/shell path.
- **Storage**: 256 GB UFS 3.1 is enough for firmware inputs plus the guest
  disk image, with room to spare if the image is kept sparse.

## Alternative considered: iDroid-style, no root

[tiann/iDroid](https://github.com/tiann/iDroid) runs unmodified iOS userspace
on Android without root or a hypervisor — but it does not virtualize
hardware or run Apple's kernel. A shim (`ikernel`) replaces XNU: guest
processes are real Linux processes in the app sandbox, their syscalls are
intercepted with seccomp and answered by the shim, and Metal is translated
to Vulkan.

The equivalent for Samsung stock firmware would not be a port of this
emulator at all. It would be a new compatibility layer that replaces the
guest Linux kernel and answers everything Samsung's userspace asks of it:
binder, SELinux policy enforcement, dma-buf/ION, KGSL and display HAL
ioctls, audio/sensor/camera HALs, KeyMint/StrongBox, RKP/Knox checks, and
so on. Native speed and no root are real advantages, and RAM is shared
with the host instead of duplicated in a guest. But the scope is larger
than the KVM port, almost none of this emulator's SoC/kernel-chain work
carries over (the Adreno front end and device models are the main reusable
parts), and Samsung's HAL/RKP surface is the hardest part of the firmware
to fake convincingly. It is recorded here as a possible separate project,
not as a shortcut for this port.

For reference, iDroid itself currently lists some Snapdragon 7 Gen 4
models as failing its GPU check, so even it may not run accelerated on the
target Edge 70 today.

## Open questions for the host device

- Does the Edge 70 expose `/dev/kvm` (adb checks pending), and is the
  owner willing to unlock the bootloader and root it — wiping it and
  affecting warranty/Play Integrity — to reach M2+?
- Is a headless adb-driven binary acceptable for M1–M3, with the APK UI
  only at M4?
