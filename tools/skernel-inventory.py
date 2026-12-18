#!/usr/bin/env python3
"""P0 inventory for the skernel exploration.

Scans an extracted Samsung stock rootfs (the super_dump/ tree produced by
extract-super.sh, or any directory containing system/, product/, vendor/,
odm/ partition folders) and writes a Markdown + JSON report: partition
sizes, build identity, native binaries with ELF interpreter and DT_NEEDED,
init services, HAL binaries, APEX modules, and Samsung-specific daemons.

Stdlib only. It reads files; it never executes guest code.

Usage:
    python3 skernel-inventory.py SUPER_DUMP_DIR [--out REPORT.md]
"""

import argparse
import json
import os
import struct
import sys
from collections import Counter, defaultdict

PARTITIONS = ("system", "product", "vendor", "odm", "system_ext",
              "system_dlkm", "vendor_dlkm")
SAMSUNG_HINTS = ("samsung", "knox", "rkp", "sec_", "sem_", "skeymint",
                 "vaultkeeper", "tzdaemon", "keymaster", "gatekeeper")


def parse_elf(path):
    """Return dict with machine/type/interp/needed, or None if not ELF."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(64)
            if len(head) < 52 or head[:4] != b"\x7fELF":
                return None
            is64 = head[4] == 2
            little = head[5] != 2
            en = "<" if little else ">"
            e_type, e_machine = struct.unpack_from(en + "HH", head, 16)
            if is64:
                e_phoff, = struct.unpack_from(en + "Q", head, 32)
                e_phentsize, e_phnum = struct.unpack_from(en + "HH", head, 54)
            else:
                e_phoff, = struct.unpack_from(en + "I", head, 28)
                e_phentsize, e_phnum = struct.unpack_from(en + "HH", head, 42)
            interp = None
            needed = []
            # First pass: program headers, collect PT_INTERP and PT_DYNAMIC.
            dyn = None
            loads = []
            for i in range(min(e_phnum, 128)):
                fh.seek(e_phoff + i * e_phentsize)
                ph = fh.read(e_phentsize)
                if len(ph) < e_phentsize:
                    break
                if is64:
                    p_type, _flags = struct.unpack_from(en + "II", ph, 0)
                    p_offset, p_vaddr, _pa, p_filesz = struct.unpack_from(
                        en + "QQQQ", ph, 8)
                else:
                    p_type, p_offset, p_vaddr = struct.unpack_from(
                        en + "III", ph, 0)
                    p_filesz, = struct.unpack_from(en + "I", ph, 16)
                if p_type == 1:  # PT_LOAD
                    loads.append((p_vaddr, p_offset, p_filesz))
                elif p_type == 3:  # PT_INTERP
                    fh.seek(p_offset)
                    interp = fh.read(p_filesz).split(b"\0")[0].decode(
                        "utf-8", "replace")
                elif p_type == 2:  # PT_DYNAMIC
                    dyn = (p_offset, p_filesz)

            def v2o(vaddr):
                for va, off, sz in loads:
                    if va <= vaddr < va + sz:
                        return off + (vaddr - va)
                return None

            if dyn:
                off, sz = dyn
                entsz = 16 if is64 else 8
                strtab = None
                need_offs = []
                for j in range(sz // entsz):
                    fh.seek(off + j * entsz)
                    raw = fh.read(entsz)
                    if len(raw) < entsz:
                        break
                    if is64:
                        tag, val = struct.unpack(en + "qQ", raw)
                    else:
                        tag, val = struct.unpack(en + "iI", raw)
                    if tag == 0:
                        break
                    if tag == 5:  # DT_STRTAB
                        strtab = v2o(val)
                    elif tag == 1:  # DT_NEEDED
                        need_offs.append(val)
                if strtab is not None:
                    for no in need_offs:
                        fh.seek(strtab + no)
                        needed.append(fh.read(256).split(b"\0")[0].decode(
                            "utf-8", "replace"))
            return {"type": e_type, "machine": e_machine, "64bit": is64,
                    "interp": interp, "needed": needed}
    except (OSError, struct.error):
        return None


def read_props(root):
    props = {}
    for part in PARTITIONS:
        for name in ("build.prop",):
            for cand in (os.path.join(root, part, name),
                         os.path.join(root, part, "system", name),
                         os.path.join(root, part, "etc", name),
                         os.path.join(root, part, "system", "etc", name)):
                try:
                    with open(cand, encoding="utf-8", errors="replace") as fh:
                        for line in fh:
                            line = line.strip()
                            if "=" in line and not line.startswith("#"):
                                k, v = line.split("=", 1)
                                props.setdefault(k.strip(), v.strip())
                except OSError:
                    pass
    return props


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("root", help="super_dump dir with partition folders")
    ap.add_argument("--out", default="skernel-inventory.md")
    args = ap.parse_args()
    root = args.root
    if not os.path.isdir(root):
        sys.exit(f"not a directory: {root}")

    part_stats = {}
    binaries = []          # (relpath, elf)
    services = []          # (name, path, rc file)
    hal_bins = []
    apexes = []
    interp_counter = Counter()
    needed_counter = Counter()
    machine_counter = Counter()

    for part in PARTITIONS:
        base = os.path.join(root, part)
        if not os.path.isdir(base):
            continue
        files = 0
        total = 0
        for dirpath, _dirs, names in os.walk(base):
            for name in names:
                path = os.path.join(dirpath, name)
                rel = os.path.relpath(path, root)
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                files += 1
                total += st.st_size
                if name.endswith(".apex"):
                    apexes.append(rel)
                if name.endswith(".rc"):
                    try:
                        with open(path, encoding="utf-8",
                                  errors="replace") as fh:
                            for line in fh:
                                parts = line.split()
                                if len(parts) >= 3 and parts[0] == "service":
                                    services.append((parts[1], parts[2], rel))
                    except OSError:
                        pass
                # Only sniff plausible executables/libraries, not every file.
                if ("/bin/" in rel or "/lib" in rel or name.endswith(".so")
                        or "linker" in name):
                    elf = parse_elf(path)
                    if elf:
                        binaries.append((rel, elf))
                        machine_counter[elf["machine"]] += 1
                        if elf["interp"]:
                            interp_counter[elf["interp"]] += 1
                        for lib in elf["needed"]:
                            needed_counter[lib] += 1
                        if "/hw/" in rel or "android.hardware." in name \
                                or "vendor.samsung" in name:
                            hal_bins.append(rel)
        part_stats[part] = {"files": files, "bytes": total}

    props = read_props(root)
    samsung_services = [s for s in services
                        if any(h in (s[0] + s[1]).lower()
                               for h in SAMSUNG_HINTS)]
    execs = [(r, e) for r, e in binaries if e["interp"]]

    def first(*keys):
        for k in keys:
            if props.get(k):
                return props[k]
        return None

    report = {
        "partitions": part_stats,
        "fingerprint": first("ro.build.fingerprint",
                             "ro.system.build.fingerprint",
                             "ro.vendor.build.fingerprint",
                             "ro.product.build.fingerprint"),
        "sdk": props.get("ro.build.version.sdk"),
        "release": props.get("ro.build.version.release"),
        "model": first("ro.product.model", "ro.product.system.model",
                       "ro.product.vendor.model", "ro.product.product.model"),
        "device": first("ro.product.device", "ro.product.vendor.device",
                        "ro.product.system.device",
                        "ro.product.product.device"),
        "elf_total": len(binaries),
        "elf_executables": len(execs),
        "machines": dict(machine_counter),
        "interpreters": dict(interp_counter),
        "top_needed": needed_counter.most_common(40),
        "services_total": len(services),
        "services": services,
        "samsung_services": samsung_services,
        "hal_binaries": sorted(set(hal_bins)),
        "apexes": sorted(set(apexes)),
    }

    lines = ["# skernel P0 inventory", ""]
    lines.append(f"- model/device: {report['model']} / {report['device']}")
    lines.append(f"- fingerprint: {report['fingerprint']}")
    lines.append(f"- Android release/sdk: {report['release']} / {report['sdk']}")
    lines.append("")
    lines.append("## Partitions")
    for part, st in part_stats.items():
        lines.append(f"- {part}: {st['files']} files, "
                     f"{st['bytes'] / 2**30:.2f} GiB")
    lines.append("")
    lines.append(f"## Native code: {len(binaries)} ELF files, "
                 f"{len(execs)} executables (with interpreter)")
    lines.append(f"- machines (e_machine): {dict(machine_counter)} "
                 "(183 = AArch64, 40 = ARM)")
    lines.append(f"- interpreters: {dict(interp_counter)}")
    lines.append("- most-needed libraries: " +
                 ", ".join(f"{n} ({c})" for n, c in report["top_needed"][:15]))
    lines.append("")
    lines.append(f"## Init services: {len(services)} total, "
                 f"{len(samsung_services)} Samsung-flavoured")
    for name, path, rc in samsung_services[:60]:
        lines.append(f"- {name}: {path} ({rc})")
    lines.append("")
    lines.append(f"## HAL binaries: {len(report['hal_binaries'])}")
    for rel in report["hal_binaries"][:80]:
        lines.append(f"- {rel}")
    lines.append("")
    lines.append(f"## APEX modules: {len(report['apexes'])}")
    for rel in report["apexes"][:60]:
        lines.append(f"- {rel}")
    lines.append("")

    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    with open(os.path.splitext(args.out)[0] + ".json", "w",
              encoding="utf-8") as fh:
        json.dump(report, fh, indent=1)
    print(f"wrote {args.out} and JSON sidecar")
    print(f"partitions={list(part_stats)} elf={len(binaries)} "
          f"execs={len(execs)} services={len(services)} "
          f"samsung_services={len(samsung_services)} "
          f"hal={len(report['hal_binaries'])} apex={len(report['apexes'])}")


if __name__ == "__main__":
    main()
