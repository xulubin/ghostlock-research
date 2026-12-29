#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
run_all.py — 适配流水线编排

对已采集（或现场采集）的侦察数据，自动跑完：
    1. recon_pull（可选，--pull）
    2. kallsyms -> A 类偏移报告
    3. BTF    -> B 类结构体偏移
    4. 汇总报告写入 04-reports/

用法：
    python run_all.py --pull                 # 现场采集 + 全流程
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
    ap.add_argument("--pull", action="store_true", help="先运行 recon_pull.py")
    ap.add_argument("--serial")
    ap.add_argument("--recon", help="已存在的侦察目录")
    args = ap.parse_args()

    if args.pull:
        hr("1/3 采集")
        run("recon_pull.py", *(["--serial", args.serial] if args.serial else []))

    recon = Path(args.recon) if args.recon else None
    if recon is None:
        # 取最新的 recon 子目录
        root = ROOT / "03-artifacts" / "recon"
        subs = sorted([d for d in root.iterdir() if d.is_dir()],
                      key=lambda d: d.stat().st_mtime) if root.exists() else []
        if not subs:
            warn("找不到侦察目录，请先 --pull 或 --recon 指定")
            return 1
        recon = subs[-1]
    info(f"侦察目录: {recon}")

    hr("2/3 A 类偏移 (kallsyms)")
    ks = recon / "kallsyms.txt"
    if ks.exists():
        run("kallsyms_offsets.py", str(ks), "--device", recon.name,
            "--json", str(recon / "offsets_A.json"),
            "--out", str(REPORTS / f"A-offsets-{recon.name}.txt"))
    else:
        warn("缺少 kallsyms.txt，跳过 A 类")

    hr("3/3 B 类偏移 (BTF)")
    btf = recon / "vmlinux.btf"
    if btf.exists():
        run("btf_dump.py", str(btf), "--structs",
            "--json", str(recon / "offsets_B.json"))
    else:
        warn("缺少 vmlinux.btf，跳过 B 类")

    print()
    ok(f"完成。报告目录: {REPORTS}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
