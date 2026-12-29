#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
kallsyms_offsets.py — A 类偏移提取（内核符号相对 _text 的偏移）

原理（来自看雪适配帖 E4 的关键认知）：
    偏移 = kallsyms 运行时地址 - _text 运行时地址，KASLR slide 在相减中抵消，
    因此**不需要链接时基址**即可直接得到 target.h 里的 A 类偏移。

前置：设备需 root（Magisk）并已 `adb pull` 出 /proc/kallsyms。

用法：
    python kallsyms_offsets.py 03-artifacts/recon/<dev>/kallsyms.txt
    python kallsyms_offsets.py kallsyms.txt --json out.json
    python kallsyms_offsets.py --selftest
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# target.h 需要的 A 类符号（源自看雪适配帖 E4 的清单）
WANTED_SYMBOLS = [
    # —— fops 伪造 / CFI 友好劫持 ——
    "noop_llseek", "copy_splice_read",
    "configfs_read_iter", "configfs_bin_write_iter",
    "ashmem_ioctl", "compat_ashmem_ioctl", "ashmem_mmap",
    "ashmem_open", "ashmem_release", "ashmem_show_fdinfo",
    "ashmem_fops", "ashmem_misc",
    # —— slab / pipe 物理读写 ——
    "anon_pipe_buf_ops", "kmalloc_caches",
    # —— SELinux / 安全钩子 ——
    "security_hook_heads", "selinux_blob_sizes", "selinux_state",
    # —— KASLR slide 泄漏（boot_id 着陆点）——
    "nfulnl_logger", "loggers", "random_table", "sysctl_bootid",
    # —— 提权目标 ——
    "init_task", "init_uts_ns", "empty_zero_page", "root_task_group",
]

# 这些是「字段地址」而非独立符号（看雪帖明确点出的两个特例），单独标注
FIELD_DERIVED = {
    "ashmem_misc.fops": "ASHMEM_MISC_FOPS = &ashmem_misc.fops = ashmem_misc + 0x10(miscdevice.fops)",
    "selinux_state.enforcing": "SELINUX_ENFORCING = selinux_state + 0x0",
}


def parse_kallsyms(text: str) -> dict[str, int]:
    """解析 `addr type name [module]` 行，返回 name -> 运行时地址。"""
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
        # 同名符号保留首个（通常是主符号）
        syms.setdefault(name, addr)
    return syms


def is_masked(syms: dict[str, int]) -> bool:
    """kptr_restrict 生效时，非 root 读 kallsyms 全是 0。"""
    addrs = [a for a in syms.values()]
    return bool(addrs) and all(a == 0 for a in addrs)


def compute_offsets(syms: dict[str, int]) -> tuple[int, dict[str, int], list[str]]:
    base = syms.get("_text")
    if base is None:
        raise SystemExit("未在 kallsyms 中找到 `_text` 符号，无法计算偏移。")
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
        f"# A 类偏移报告 — {device}",
        f"# _text(runtime) = 0x{base:016x}",
        f"# 偏移 = 符号运行时地址 - _text，KASLR slide 已抵消",
        "",
        "# ---- 关注符号 ----",
    ]
    width = max((len(k) for k in offs), default=20)
    for k, v in offs.items():
        lines.append(f"{k:<{width}}  0x{v:x}")
    lines += ["", "# ---- 字段派生（非独立符号，需用 B 类字段偏移计算）----"]
    for k, v in FIELD_DERIVED.items():
        lines.append(f"{k:<{width}}  {v}")
    if missing:
        lines += ["", f"# ---- 缺失 {len(missing)} 个 ----", "# " + ", ".join(missing)]
    return "\n".join(lines) + "\n"


def selftest() -> int:
    # 取样自看雪帖 E4 的 OnePlus 13T 实测偏移，反推出运行时地址以构造样例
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
    assert "configfs_read_iter" in missing  # 样例未提供，应落入 missing

    print(report("SELFTEST", got_base, offs, missing))
    print("[+] SELFTEST PASS — kallsyms 偏移计算与 _text 抵消逻辑正确")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="kallsyms -> A 类偏移")
    ap.add_argument("kallsyms", nargs="?", help="kallsyms 文本文件")
    ap.add_argument("--device", default="unknown", help="设备标识（写入报告头）")
    ap.add_argument("--json", help="结果写 JSON")
    ap.add_argument("--out", help="报告写文件")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if not args.kallsyms:
        ap.error("需要 kallsyms.txt，或 --selftest")

    text = Path(args.kallsyms).read_text(encoding="utf-8", errors="replace")
    syms = parse_kallsyms(text)
    if is_masked(syms):
        raise SystemExit("kallsyms 地址全为 0（kptr_restrict / 未 root），请用 su 重新采集。")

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
        print(f"[+] 报告 -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
