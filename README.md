# android_device_coolpad_cpday11-kernel (`android16-6.12-kmi6`)

ROM-agnostic GKI `6.12` kernel artifacts and vendor boot modules for **Coolpad CPDAY11 (`MT6789`)**, built from source using [`cpday11-dev/kernel_manifest`](https://github.com/cpday11-dev/kernel_manifest).

## Included Artifacts
- `Image` (`42,912,256` bytes): Stamped GKI **`6.12.92-android16-6-ga4392e362871-4k`** (`KMI_GENERATION=6`, `clang-r536225`, `common-android16-6.12-2026-09`)
- `system_dlkm/`: 111 matching `.ko` modules + `modules.load` (90 entries)
- `vendor_ramdisk/`: 174 stock 120Hz MT6789 `.ko` modules + `modules.load` (167 entries) + `modules.load.recovery` (170 entries)
- `dtb/mt6789.dtb` (`197,985` bytes): Stock MT6789 DTB
- `dtbo.img` (`40,960` bytes): Stock `dtbo_a.img` trimmed to page-aligned payload (preserves DTBO + MTK certs, leaves room for AVB hash footer)
- `check_kmi.py`: KMI symbol & CRC ABI gate checker

## KMI ABI Gate Status
Verified against all **362** vendor modules (174 in `vendor_ramdisk/` + 188 in stock `vendor_dlkm.img`/`odm_dlkm.img`):
```text
RESULT: modules=362 matched=17581 vendor_internal=2714 missing=0 crc_mismatch=0
PASS: 0 missing symbols, 0 CRC mismatches!
```

## Rebuild From Source
See [`cpday11-dev/kernel_manifest`](https://github.com/cpday11-dev/kernel_manifest) to rebuild `Image` and `system_dlkm/*.ko` from scratch with AOSP Kleaf/Bazel.
