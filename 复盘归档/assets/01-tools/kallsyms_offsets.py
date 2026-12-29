#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
kallsyms_offsets.py — Class A offset extraction (kernel symbol offsets relative to _text)

Principle (key insight from E4 of the Kanxue adaptation post):
    offset = kallsyms runtime address - _text runtime address; the KASLR slide cancels out in the
    subtraction, so the Class A offsets for target.h are obtained directly **without needing the
    link-time base address**.

Prerequisite: the device must be rooted (Magisk) and /proc/kallsyms already `adb pull`ed.

Usage:
    python kallsyms_offsets.py 03-artifacts/recon/<dev>/kallsyms.txt
    python kallsyms_offsets.py kallsyms.txt --json out.json
    python kallsyms_offsets.py --selftest
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Class A symbols needed by target.h (from the list in E4 of the Kanxue adaptation post)
WANTED_SYMBOLS = [
    # -- fops forgery / CFI-friendly hijack --
    "noop_llseek", "copy_splice_read",
    "configfs_read_iter", "configfs_bin_write_iter",
    "ashmem_ioctl", "compat_ashmem_ioctl", "ashmem_mmap",
    "ashmem_open", "ashmem_release", "ashmem_show_fdinfo",
    "ashmem_fops", "ashmem_misc",
    # -- slab / pipe physical read-write --
    "anon_pipe_buf_ops", "kmalloc_caches",
    # -- SELinux / security hooks --
    "security_hook_heads", "selinux_blob_sizes", "selinux_state",
    # -- KASLR slide leak (boot_id landing point) --
    "nfulnl_logger", "loggers", "random_table", "sysctl_bootid",
    # -- privilege escalation targets --
    "init_task", "init_uts_ns", "empty_zero_page", "root_task_group",
]

# These are "field addresses" rather than standalone symbols (the two special cases explicitly called out
# in the Kanxue post), annotated separately
FIELD_DERIVED = {
    "ashmem_misc.fops": "ASHMEM_MISC_FOPS = &ashmem_misc.fops = ashmem_misc + 0x10(miscdevice.fops)",
    "selinux_state.enforcing": "SELINUX_ENFORCING = selinux_state + 0x0",
}


def parse_kallsyms(text: str) -> dict[str, int]:
    """Parse `addr type name [module]` lines and return name -> runtime address."""
    syms: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        addr_s, _type, name = parts[0], parts[1], parts[2]
        try:
            addr = int(addr_s, 16)
        except ValueError:
            continue
        # For duplicate names keep the first one (usually the main symbol)
        syms.setdefault(name, addr)
    return syms


def is_masked(syms: dict[str, int]) -> bool:
    """When kptr_restrict is in effect, non-root reads of kallsyms are all 0."""
    addrs = [a for a in syms.values()]
    return bool(addrs) and all(a == 0 for a in addrs)


def compute_offsets(syms: dict[str, int]) -> tuple[int, dict[str, int], list[str]]:
    base = syms.get("_text")
    if base is None:
        raise SystemExit("`_text` symbol not found in kallsyms; cannot compute offsets.")
    offs: dict[str, int] = {}
    missing = []
    for name in WANTED_SYMBOLS:
        if name in syms:
            offs[name] = syms[name] - base
        else:
            missing.append(name)
    return base, offs, missing


def report(device: str, base: int, offs: dict[str, int], missing: list[str]) -> str:
    lines = [
        f"# Class A offset report — {device}",
        f"# _text(runtime) = 0x{base:016x}",
        f"# offset = symbol runtime address - _text, KASLR slide cancelled out",
        "",
        "# ---- symbols of interest ----",
    ]
    width = max((len(k) for k in offs), default=20)
    for k, v in offs.items():
        lines.append(f"{k:<{width}}  0x{v:x}")
    lines += ["", "# ---- field-derived (not standalone symbols; compute with Class B field offsets) ----"]
    for k, v in FIELD_DERIVED.items():
        lines.append(f"{k:<{width}}  {v}")
    if missing:
        lines += ["", f"# ---- {len(missing)} missing ----", "# " + ", ".join(missing)]
    return "\n".join(lines) + "\n"


def selftest() -> int:
    # Offsets sampled from the OnePlus 13T measurements in E4 of the Kanxue post, inverted into runtime
    # addresses to construct the sample
    base = 0xFFFFFFE71B800000
    expect = {
        "noop_llseek":     0x3D19F4,
        "copy_splice_read": 0x41EC54,
        "ashmem_fops":     0x12DC4D8,
        "kmalloc_caches":  0x1664E10,
        "nfulnl_logger":   0x2102748,
        "loggers":         0x2102690,
        "init_task":       0x210E780,
        "sysctl_bootid":   0x236A0D8,
        "random_table":    0x2229400,
    }
    lines = [f"{base:016x} T _text", f"{base + 0x10000:016x} T _stext"]
    lines += [f"{base + off:016x} D {name}" for name, off in expect.items()]
    syms = parse_kallsyms("\n".join(lines) + "\n")

    assert not is_masked(syms)
    got_base, offs, missing = compute_offsets(syms)
    assert got_base == base, hex(got_base)
    for name, off in expect.items():
        assert offs[name] == off, f"{name}: {offs[name]:#x} != {off:#x}"
    assert "configfs_read_iter" in missing  # not provided in the sample, should fall into missing

    print(report("SELFTEST", got_base, offs, missing))
    print("[+] SELFTEST PASS — kallsyms offset computation and _text cancellation logic are correct")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="kallsyms -> Class A offsets")
    ap.add_argument("kallsyms", nargs="?", help="kallsyms text file")
    ap.add_argument("--device", default="unknown", help="device identifier (written into the report header)")
    ap.add_argument("--json", help="write results as JSON")
    ap.add_argument("--out", help="write report to file")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if not args.kallsyms:
        ap.error("kallsyms.txt is required, or --selftest")

    text = Path(args.kallsyms).read_text(encoding="utf-8", errors="replace")
    syms = parse_kallsyms(text)
    if is_masked(syms):
        raise SystemExit("all kallsyms addresses are 0 (kptr_restrict / not root); re-collect using su.")

    base, offs, missing = compute_offsets(syms)
    text_report = report(args.device, base, offs, missing)
    print(text_report)

    if args.json:
        Path(args.json).write_text(json.dumps(
            {"device": args.device, "_text": f"0x{base:x}",
             "offsets": {k: f"0x{v:x}" for k, v in offs.items()},
             "missing": missing}, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"[+] JSON -> {args.json}")
    if args.out:
        Path(args.out).write_text(text_report, encoding="utf-8")
        print(f"[+] report -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
