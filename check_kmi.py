#!/usr/bin/env python3
"""KMI symbol & CRC ABI gate checker for Coolpad CPDAY11 (GKI 6.12, KMI_GENERATION=6).

Verifies that every symbol imported by vendor kernel modules (.ko files in
vendor_ramdisk, vendor_dlkm.img, and odm_dlkm.img) exists in the built kernel's
Module.symvers (or exported symbols across the checked modules themselves) with
an identical CRC.
"""
import argparse
import glob
import os
import shutil
import struct
import subprocess
import sys
import tempfile


def load_symvers(path: str) -> dict[str, int]:
    syms: dict[str, int] = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            parts = line.strip().split("\t")
            if len(parts) >= 2:
                syms[parts[1]] = int(parts[0], 16)
    return syms


def read_elf_versions(ko_path: str) -> list[tuple[str, int]]:
    out = subprocess.check_output(["readelf", "-S", "-W", ko_path], text=True)
    for line in out.splitlines():
        if "] __versions " in line:
            cols = line.split("]", 1)[1].split()
            off = int(cols[3], 16)
            size = int(cols[4], 16)
            with open(ko_path, "rb") as f:
                f.seek(off)
                data = f.read(size)
            entries: list[tuple[str, int]] = []
            for i in range(0, len(data), 64):
                if i + 64 > len(data):
                    break
                crc = struct.unpack_from("<Q", data, i)[0] & 0xFFFFFFFF
                name = data[i + 8 : i + 64].split(b"\x00", 1)[0].decode("ascii", "ignore")
                if name:
                    entries.append((name, crc))
            return entries
    return []


def collect_exports_from_ko(ko_path: str) -> set[str]:
    out = subprocess.check_output(["readelf", "-s", "-W", ko_path], text=True)
    exports: set[str] = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 8 and parts[6] != "UND" and parts[4] in ("GLOBAL", "WEAK"):
            name = parts[7]
            if name.startswith("__kstrtab_") or name.startswith("__ksymtab_"):
                continue
            exports.add(name)
    return exports


def extract_erofs(img_path: str, out_dir: str, fsck_erofs: str) -> None:
    subprocess.run(
        [fsck_erofs, f"--extract={out_dir}", img_path],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def find_kos(root: str) -> list[str]:
    return sorted(glob.glob(os.path.join(root, "**", "*.ko"), recursive=True))


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify GKI KMI symbol & CRC match against vendor modules.")
    parser.add_argument("--symvers", required=True, help="Path to kernel_aarch64_Module.symvers or vmlinux.symvers")
    parser.add_argument("--ko-dir", action="append", default=[], help="Directory containing .ko files (repeatable)")
    parser.add_argument("--erofs", action="append", default=[], help="EROFS .img containing .ko files (repeatable)")
    parser.add_argument("--fsck-erofs", default="fsck.erofs", help="Path to fsck.erofs binary")
    args = parser.parse_args()

    if not args.ko_dir and not args.erofs:
        parser.error("Provide at least one --ko-dir or --erofs source to verify.")

    symvers = load_symvers(args.symvers)
    print(f"Loaded {len(symvers)} exported symbols from {args.symvers}")

    tmp_dirs: list[str] = []
    ko_files: list[str] = []
    try:
        for d in args.ko_dir:
            if not os.path.isdir(d):
                print(f"ERROR: directory not found: {d}", file=sys.stderr)
                return 2
            ko_files.extend(find_kos(d))

        for img in args.erofs:
            if not os.path.isfile(img):
                print(f"ERROR: image not found: {img}", file=sys.stderr)
                return 2
            td = tempfile.mkdtemp(prefix="kmi_chk_")
            tmp_dirs.append(td)
            extract_erofs(img, td, args.fsck_erofs)
            ko_files.extend(find_kos(td))

        print(f"Checking {len(ko_files)} vendor .ko modules...")

        vendor_exports: set[str] = set()
        for ko in ko_files:
            vendor_exports.update(collect_exports_from_ko(ko))

        matched = 0
        vendor_internal = 0
        missing: list[tuple[str, str]] = []
        mismatched: list[tuple[str, str, int, int]] = []

        for ko in ko_files:
            base = os.path.basename(ko)
            for name, crc in read_elf_versions(ko):
                if name in symvers:
                    if symvers[name] == crc:
                        matched += 1
                    else:
                        mismatched.append((base, name, crc, symvers[name]))
                elif name in vendor_exports:
                    # Symbol exported by another vendor module (no kernel CRC entry in Module.symvers).
                    vendor_internal += 1
                else:
                    missing.append((base, name))

        print(
            f"RESULT: modules={len(ko_files)} matched={matched} "
            f"vendor_internal={vendor_internal} missing={len(missing)} crc_mismatch={len(mismatched)}"
        )

        if missing:
            print("Missing symbols (first 20):", file=sys.stderr)
            for base, name in missing[:20]:
                print(f"  {base}: {name}", file=sys.stderr)

        if mismatched:
            print("CRC mismatches (first 20):", file=sys.stderr)
            for base, name, got, exp in mismatched[:20]:
                print(f"  {base}: {name} (module=0x{got:08x}, kernel=0x{exp:08x})", file=sys.stderr)

        if missing or mismatched:
            return 1
        print("PASS: 0 missing symbols, 0 CRC mismatches!")
        return 0
    finally:
        for td in tmp_dirs:
            shutil.rmtree(td, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
