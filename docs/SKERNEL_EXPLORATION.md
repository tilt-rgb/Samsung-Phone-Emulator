# Exploration: iDroid-style Samsung userspace on Android, no root

Working name: **skernel** — a kernel shim that runs Samsung stock *userspace*
(One UI) natively on an Android host, inside an ordinary app, no root, no
bootloader unlock, no hypervisor. This is a separate project from the
emulator port in `ANDROID_PORT.md`; it does not run the Samsung kernel,
boot chain, or SoC firmware, and it does not reuse reveny's emulator except
possibly its Adreno/device knowledge.

Reference: [tiann/iDroid](https://github.com/tiann/iDroid) runs unmodified
iOS userspace on Android by replacing XNU with a shim (`ikernel`): guest
processes are real Linux processes in the app sandbox, syscalls are trapped
with seccomp and answered by the shim, hardware is described rather than
emulated, and Metal is translated to Vulkan. Note iDroid is GPL-3.0; this
exploration is clean-room at the concept level and must not copy its code
into this MIT-licensed tree.

Target host: Motorola Edge 70, 8 GB RAM, Snapdragon 7 Gen 4, Android 16,
fully stock, locked bootloader. Guest: Galaxy S23 stock userspace from
a firmware package the user supplies — the package actually obtained
and extracted is SM-S911B (dm1q) EUX S911BXXS8CYBD, Android 14 /
One UI 6.1.1, which serves skernel (same SoC/userspace) even though
the faithful emulator port is tied to the S23+ (dm2q). No Samsung
firmware is distributed with any of this.

## Status (2026-12-18)

- **P0 done.** Firmware downloaded in the VM, AP MD5 verified, super
  unpacked into 7 EROFS partitions (~13 GB extracted, local only).
  Inventory: 5,908 ELF, 802 executables, 367 init services (48
  Samsung), 69 HAL service executables, 41 APEX. Runtime APEX linker
  located/extracted; rootfs mapping documented in `docs/P1_DESIGN.md`.
- **P1 done on device** (2026-12-18, stock Edge 70): guest toybox
  and sh ran under the loader + seccomp-notify supervisor, exit 0,
  ~600+ trapped syscalls, libraries loaded from the rootfs, mmap
  PROT_EXEC from the shell domain worked. Design in
  `docs/P1_DESIGN.md` (including the v1 jump-to-address-0 bug found
  by the first on-device run and fixed in v2).
- **P2 done on device** (2026-12-18, stock Edge 70): guest sh spawns
  children, identity lies, fake Samsung prop_area (693 props,
  `getprop` SM-S911B + fingerprint on device), ~5,200 trapped
  syscalls, exit 0. Design in `docs/P2_DESIGN.md`.
- **P3 prototype built** (design in `docs/P3_DESIGN.md`): userspace
  binder shim in the supervisor — fake /dev/binder|hwbinder|vndbinder
  (memfd), deferred seccomp notifications as blocking WRITE_READ,
  transaction routing with parcel object translation and fd passing
  (pidfd_getfd + ADDFD), death notifications, supervisor
  IServiceManager registry with real guest servicemanager able to
  claim handle 0, SELinux context/access lies closing the P2
  u:r:shell:s0 leak. Raw-protocol binder_test passes in the VM
  (register/echo/fd/death); on-device gate is `p3-test` in the
  p3-adb bundle (binder_test + guest service/servicemanager).
- **P2 prototype built** (design in `docs/P2_DESIGN.md`): execve
  re-entry via SIGSYS handler in the guest process (same PID, real
  wait4 semantics), multi-tracee supervisor with per-process guest
  cwd/exe, identity lies (uid/gid/uname/caps), relative/dirfd path
  translation, selective /proc lies, /dev/binder+kvm blocked, and
  guest properties served as a generated single prop_area memfd
  (693 props from build.prop files; stat+fstat lies so bionic
  accepts it instead of reading host properties). Validated on
  x86_64 host rootfs (exec, nested shell exit codes, identity,
  chdir, script exec) and guest getprop against the generated area
  under qemu. Remaining gate: on-device P2 run via adb.

## Why Android-on-Android is easier than iOS-on-Android, in places

- Same syscall ABI: guest and host are both arm64 Linux. Most plain POSIX
  syscalls can pass straight through to the host kernel; the shim only has
  to intercept the ones that must lie (paths, identity, devices, mounts,
  SELinux, properties).
- Same binary format and libc family: ELF + bionic dynamic linker, no
  Mach-O/dyld-cache rebasing, no pointer-authentication key games.
- Binder, HAL interfaces (AIDL/HIDL), and the Android init/zygote/
  system_server architecture are open source and documented; the shim can
  implement the kernel side of binder in userspace with the real protocol.
- GPU: guest and host are both Qualcomm Adreno. Substituting host vendor
  GPU userspace libraries (Adreno 722) for the guest's (Adreno 740) may
  avoid a full KGSL ioctl emulation, if the HAL/gralloc contracts line up.

## Why it is harder than it looks

- **One UID, no privileges.** Every guest process is the app's UID in the
  app sandbox. Guest init/zygote/system_server assume root, distinct UIDs
  per app, capabilities, cgroups, and SELinux domains. All of that must be
  faked consistently in the shim (uid/gid translation, fake
  `/proc/<pid>/status`, fake capability and SELinux answers).
- **W^X and phantom processes.** Android forbids executing files from
  app-writable storage and limits child processes ("phantom process"
  killer). iDroid solves both (custom loader mapping code itself;
  developer-options/ADB setting for the process limit); skernel needs the
  same class of solutions: a custom ELF loader that maps guest segments
  executable itself, and the process-limit setting during setup.
- **Binder is the real kernel interface.** Almost everything in Android
  userspace talks binder. The shim must implement binder transactions,
  death notifications, and fd passing between guest processes, plus fake
  `servicemanager`/`hwservicemanager` registries.
- **HALs expect kernel drivers.** Display (HWC/gralloc), audio, camera,
  sensors, keymint, radio, fingerprint. Each needs a shim backend onto
  host APIs (Surface, AAudio, Camera2, SensorManager, host keystore) or a
  convincing stub. Samsung's proprietary services additionally probe
  RKP/Knox/verified-boot state and may refuse to run when answers look
  wrong; some (Knox, attestation, Samsung Pay) will never work and are
  out of scope.
- **Scale.** iDroid is over a thousand commits of work. A One UI shim is
  the same order of magnitude: months of iterative bring-up, daemon by
  daemon, not a weekend port. The proof ladder below exists to kill the
  idea early if a fundamental blocker appears.

## Proof ladder (each step has a kill criterion)

- **P0 — firmware inventory.** Extract `system`, `product`, `vendor`,
  `odm` from the S23 stock package (super partition; EROFS/ext4), catalog
  native binaries, linker, HAL services, and Samsung-specific daemons.
  *Kill:* none expected; this is bookkeeping. The user already has Samsung
  super-extraction experience from the SM-A236M.
- **P1 — one guest binary runs.** Minimal Android app/native binary with a
  custom ELF loader runs a trivial guest program (e.g. `toybox`/`linker64`)
  from the extracted rootfs, with a seccomp filter logging every syscall.
  *Kill:* if the guest linker/libc cannot be brought up in the sandbox at
  all, stop.
- **P2 — path and identity lies.** Shim translates guest paths
  (`/system`, `/vendor`, `/data`, `/proc`, `/sys`, `/dev`) into the app
  rootfs and fakes identity (uid, SELinux context, properties area).
  A guest shell with core utilities works interactively.
  *Kill:* if basic daemons require kernel features that cannot be faked
  from userspace (e.g. real namespace/mount operations with no shim
  equivalent), reassess.
- **P3 — binder shim.** Guest processes register and call services through
  the shim's binder implementation; a fake servicemanager answers.
  *Kill:* binder semantics that depend on kernel scheduling/identity in
  ways the shim cannot reproduce.
- **P4 — graphics path.** Guest SurfaceFlinger/HWC replaced or shimmed
  onto a host Surface; first guest-drawn frame on screen, software
  rendering acceptable. Then GPU library substitution or Vulkan path.
  *Kill:* gralloc/HWC contract cannot be bridged without kernel dma-buf
  features the sandbox lacks.
- **P5 — zygote + system_server + One UI Home.** The long tail: dozens of
  services brought up one by one, Samsung framework services stubbed or
  satisfied, until the One UI launcher draws and responds to touch.
  *Kill:* a hard dependency on Knox/RKP/attestation in the boot path of
  system_server or the launcher.

## Scope choices to make before P1

1. **Goal**: confirmed 2026-12-18 — One UI Home on screen (full system),
   not just a Samsung-apps container. P0 tooling:
   `tools/skernel-inventory.py` scans an extracted `super_dump/` tree and
   reports partitions, build identity, ELF executables/interpreters/
   DT_NEEDED, init services (Samsung-flavoured ones flagged), HAL
   binaries, and APEX modules, as Markdown + JSON. It only reads files;
   it never executes guest code.
2. **Firmware source**: user-supplied S23 package, extracted on PC and
   copied over, vs in-app download/extraction like iDroid.
3. **Host checks first** (non-destructive, via adb): kernel version,
   `/dev/kvm` presence (for the other project), Vulkan extension floor on
   the Adreno 722, free storage (rootfs + data will want tens of GB), and
   the phantom-process-limit setting.
