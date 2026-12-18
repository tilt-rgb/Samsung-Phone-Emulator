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

## Open questions for the host device

- Which exact phone will host this (SoC, RAM, rooted?, custom kernel?),
  and does it expose `/dev/kvm`?
- Is a headless adb-driven binary acceptable for M1–M3, with the APK UI
  only at M4?
