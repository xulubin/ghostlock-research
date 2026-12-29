#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
run_all.py — adaptation pipeline orchestration

For already-collected (or freshly collected) recon data, automatically runs:
    1. recon_pull (optional, --pull)
    2. kallsyms -> Class A offset report
    3. BTF      -> Class B struct offsets
    4. summary report written to 04-reports/

Usage:
    python run_all.py --pull                 # collect on-device + full pipeline
    python run_all.py --recon 03-artifacts/recon/<dev>
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from common import REPORTS, ROOT, hr, info, ok, warn


def run(script: str, *args: str) -> int:
    cmd = [sys.executable, str(ROOT / script), *args]
    info("$ " + " ".join(cmd))
    return subprocess.call(cmd)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pull", action="store_true", help="run recon_pull.py first")
    ap.add_argument("--serial")
    ap.add_argument("--recon", help="existing recon directory")
    args = ap.parse_args()

    if args.pull:
        hr("1/3 collect")
        run("recon_pull.py", *(["--serial", args.serial] if args.serial else []))

    recon = Path(args.recon) if args.recon else None
    if recon is None:
        # take the newest recon subdirectory
        root = ROOT / "03-artifacts" / "recon"
        subs = sorted([d for d in root.iterdir() if d.is_dir()],
                      key=lambda d: d.stat().st_mtime) if root.exists() else []
        if not subs:
            warn("no recon directory found; use --pull first or specify one with --recon")
            return 1
        recon = subs[-1]
    info(f"recon directory: {recon}")

    hr("2/3 Class A offsets (kallsyms)")
    ks = recon / "kallsyms.txt"
    if ks.exists():
        run("kallsyms_offsets.py", str(ks), "--device", recon.name,
            "--json", str(recon / "offsets_A.json"),
            "--out", str(REPORTS / f"A-offsets-{recon.name}.txt"))
    else:
        warn("kallsyms.txt missing, skipping Class A")

    hr("3/3 Class B offsets (BTF)")
    btf = recon / "vmlinux.btf"
    if btf.exists():
        run("btf_dump.py", str(btf), "--structs",
            "--json", str(recon / "offsets_B.json"))
    else:
        warn("vmlinux.btf missing, skipping Class B")

    print()
    ok(f"done. report directory: {REPORTS}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
