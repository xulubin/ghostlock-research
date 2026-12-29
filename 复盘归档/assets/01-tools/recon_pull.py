#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
recon_pull.py — 真机侦察数据采集（CVE-2026-43499 适配前置）

一次性从设备拉取跨设备适配所需的全部原始数据：
    * 设备指纹（型号 / 构建号 / 内核版本 / 安全补丁级别）
    * /proc/kallsyms        -> A 类符号偏移
    * /sys/kernel/btf/vmlinux -> B 类结构体偏移
    * /proc/config.gz       -> C 类布局/加固选项
    * /proc/iomem           -> 内核物理加载地址
    * /proc/sys/kernel/random/boot_id -> KASLR slide 泄漏着陆点
    * 关键加固项快照（CFI / UBSAN / RANDOMIZE_KSTACK_OFFSET / panic 策略）

用法：
    python recon_pull.py                 # 自动选设备
    python recon_pull.py --serial <sn>
    python recon_pull.py --no-root       # 仅采集无需 root 的项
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

# 目标文件：设备路径 -> (本地文件名, 是否二进制, 是否需要 root)
TARGETS = [
    ("/proc/version",                    "version.txt",      False, False),
    ("/proc/kallsyms",                   "kallsyms.txt",     False, True),
    ("/sys/kernel/btf/vmlinux",          "vmlinux.btf",      True,  False),
    ("/proc/config.gz",                  "config.gz",        True,  False),
    ("/proc/iomem",                      "iomem.txt",        False, False),
    ("/proc/sys/kernel/random/boot_id",  "boot_id.txt",      False, False),
    ("/sys/fs/selinux/enforce",          "selinux_enforce.txt", False, False),
]

# 加固相关 config 项（决定哪些子技术在本机可用；源自看雪帖 E4 的教训）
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
                # 二进制必须走 exec-out，否则 pty 会污染数据
                data = exec_out(f"cat {dev_path}", serial=serial, root=root, check=True)
            else:
                data = sh(f"cat {dev_path}", serial=serial, root=root, check=True)
        except Exception as e:  # noqa: BLE001
            warn(f"{dev_path}: {e}")
            continue
        # 二进制目标：防止把 shell 报错文本（如 "cat: ...: Permission denied"）当成数据存盘
        if binary and isinstance(data, bytes) and (
            not data or data[:16].lstrip().startswith((b"cat: ", b"head: ", b"ls: ", b"/system/bin/sh"))
        ):
            warn(f"{dev_path}: 被拒绝或无数据（{data[:60]!r}），已跳过")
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
        warn(f"config.gz 解压失败: {e}")
        return
    (outdir / "kernel.config").write_text(raw, encoding="utf-8")
    ok("config.gz -> kernel.config")
    hi = [ln for ln in raw.splitlines() if any(ln.startswith(k + "=") for k in HARDEN_KEYS)]
    (outdir / "hardening.txt").write_text("\n".join(hi) + "\n", encoding="utf-8")
    ok(f"hardening.txt ({len(hi)} 项)")


def main() -> int:
    ap = argparse.ArgumentParser(description="GhostLock 真机侦察采集")
    ap.add_argument("--serial", help="adb 序列号")
    ap.add_argument("--no-root", action="store_true", help="不使用 su")
    ap.add_argument("--outdir", help="输出目录（默认 03-artifacts/recon/<device>）")
    args = ap.parse_args()

    serial = pick_device(args.serial)
    hr(f"设备 {serial}")
    root = (not args.no_root) and is_root(serial)
    if not root:
        warn("su 不可用（或 --no-root）。kallsyms 将为 0，A 类偏移无法提取。")

    tag = str(sh("getprop ro.product.device", serial=serial, root=False, check=False)).strip() or serial
    outdir = Path(args.outdir) if args.outdir else RECON / tag
    outdir.mkdir(parents=True, exist_ok=True)

    (outdir / "props.txt").write_text(collect_props(serial), encoding="utf-8")
    ok("props.txt")
    collect_targets(serial, outdir, use_root=root)
    unpack_config(outdir)

    print()
    info(f"侦察数据目录: {outdir}")
    info("下一步: python kallsyms_offsets.py <kallsyms.txt> --device <dev>")
    info("        python btf_dump.py <vmlinux.btf> --structs --json <out.json>")
    return 0


if __name__ == "__main__":
    sys.exit(main())
