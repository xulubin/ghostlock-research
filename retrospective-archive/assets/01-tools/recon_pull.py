#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
recon_pull.py — on-device reconnaissance data collection (prerequisite for CVE-2026-43499 adaptation)

One-shot pull of all raw data needed for cross-device adaptation from the device:
    * device fingerprint (model / build number / kernel version / security patch level)
    * /proc/kallsyms        -> Class A symbol offsets
    * /sys/kernel/btf/vmlinux -> Class B struct offsets
    * /proc/config.gz       -> Class C layout/hardening options
    * /proc/iomem           -> kernel physical load address
    * /proc/sys/kernel/random/boot_id -> KASLR slide leak landing point
    * snapshot of key hardening options (CFI / UBSAN / RANDOMIZE_KSTACK_OFFSET / panic policy)

Usage:
    python recon_pull.py                 # auto-select device
    python recon_pull.py --serial <sn>
    python recon_pull.py --no-root       # only collect items that need no root
"""
from __future__ import annotations

import argparse
import gzip
import sys
from pathlib import Path

from common import (REPORTS, RECON, exec_out, hr, info, is_root, ok,
                    pick_device, sh, warn)

PROPS = [
    "ro.product.device", "ro.product.model", "ro.product.name",
    "ro.build.fingerprint", "ro.build.version.release",
    "ro.build.version.security_patch", "ro.build.display.id",
    "ro.board.platform", "ro.boot.hardware", "ro.build.type",
]

# Target files: device path -> (local filename, is binary, needs root)
TARGETS = [
    ("/proc/version",                    "version.txt",      False, False),
    ("/proc/kallsyms",                   "kallsyms.txt",     False, True),
    ("/sys/kernel/btf/vmlinux",          "vmlinux.btf",      True,  False),
    ("/proc/config.gz",                  "config.gz",        True,  False),
    ("/proc/iomem",                      "iomem.txt",        False, False),
    ("/proc/sys/kernel/random/boot_id",  "boot_id.txt",      False, False),
    ("/sys/fs/selinux/enforce",          "selinux_enforce.txt", False, False),
]

# Hardening-related config keys (decide which sub-techniques are usable on this device; from the lessons in E4 of the Kanxue post)
HARDEN_KEYS = [
    "CONFIG_FUTEX_PI", "CONFIG_CFI_CLANG", "CONFIG_RANDOMIZE_BASE",
    "CONFIG_RANDOMIZE_KSTACK_OFFSET", "CONFIG_UBSAN", "CONFIG_UBSAN_TRAP",
    "CONFIG_UBSAN_ARRAY_BOUNDS", "CONFIG_PANIC_ON_OOPS",
    "CONFIG_BUG_ON_DATA_CORRUPTION", "CONFIG_KASAN", "CONFIG_KPTI",
    "CONFIG_ARM64_VA_BITS", "CONFIG_USERFAULTFD", "CONFIG_BPF_JIT_ALWAYS_ON",
    "CONFIG_STATIC_USERMODE_HELPER", "CONFIG_SECURITY_SELINUX",
]


def collect_props(serial: str) -> str:
    lines = []
    for p in PROPS:
        val = str(sh(f"getprop {p}", serial=serial, root=False, check=False)).strip()
        lines.append(f"{p}={val}")
    kver = str(sh("uname -a", serial=serial, root=False, check=False)).strip()
    lines.append(f"uname={kver}")
    return "\n".join(lines) + "\n"


def collect_targets(serial: str, outdir: Path, use_root: bool) -> None:
    for dev_path, local_name, binary, need_root in TARGETS:
        root = use_root and need_root
        try:
            if binary:
                # Binaries must go through exec-out, otherwise the pty contaminates the data
                data = exec_out(f"cat {dev_path}", serial=serial, root=root, check=True)
            else:
                data = sh(f"cat {dev_path}", serial=serial, root=root, check=True)
        except Exception as e:  # noqa: BLE001
            warn(f"{dev_path}: {e}")
            continue
        # Binary targets: prevent shell error text (e.g. "cat: ...: Permission denied") from being saved as data
        if binary and isinstance(data, bytes) and (
            not data or data[:16].lstrip().startswith((b"cat: ", b"head: ", b"ls: ", b"/system/bin/sh"))
        ):
            warn(f"{dev_path}: denied or no data ({data[:60]!r}), skipped")
            continue
        dst = outdir / local_name
        if isinstance(data, bytes):
            dst.write_bytes(data)
        else:
            dst.write_text(data, encoding="utf-8", errors="replace")
        ok(f"{dev_path} -> {local_name} ({dst.stat().st_size} bytes)")


def unpack_config(outdir: Path) -> None:
    gz = outdir / "config.gz"
    if not gz.exists():
        return
    try:
        raw = gzip.decompress(gz.read_bytes()).decode("utf-8", errors="replace")
    except Exception as e:  # noqa: BLE001
        warn(f"config.gz decompression failed: {e}")
        return
    (outdir / "kernel.config").write_text(raw, encoding="utf-8")
    ok("config.gz -> kernel.config")
    hi = [ln for ln in raw.splitlines() if any(ln.startswith(k + "=") for k in HARDEN_KEYS)]
    (outdir / "hardening.txt").write_text("\n".join(hi) + "\n", encoding="utf-8")
    ok(f"hardening.txt ({len(hi)} entries)")


def main() -> int:
    ap = argparse.ArgumentParser(description="GhostLock on-device recon collection")
    ap.add_argument("--serial", help="adb serial")
    ap.add_argument("--no-root", action="store_true", help="do not use su")
    ap.add_argument("--outdir", help="output directory (default 03-artifacts/recon/<device>)")
    args = ap.parse_args()

    serial = pick_device(args.serial)
    hr(f"device {serial}")
    root = (not args.no_root) and is_root(serial)
    if not root:
        warn("su unavailable (or --no-root). kallsyms will be 0 and Class A offsets cannot be extracted.")

    tag = str(sh("getprop ro.product.device", serial=serial, root=False, check=False)).strip() or serial
    outdir = Path(args.outdir) if args.outdir else RECON / tag
    outdir.mkdir(parents=True, exist_ok=True)

    (outdir / "props.txt").write_text(collect_props(serial), encoding="utf-8")
    ok("props.txt")
    collect_targets(serial, outdir, use_root=root)
    unpack_config(outdir)

    print()
    info(f"recon data directory: {outdir}")
    info("next step: python kallsyms_offsets.py <kallsyms.txt> --device <dev>")
    info("           python btf_dump.py <vmlinux.btf> --structs --json <out.json>")
    return 0


if __name__ == "__main__":
    sys.exit(main())
