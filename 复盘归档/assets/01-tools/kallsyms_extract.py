#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
kallsyms_extract.py — 从裸 arm64 Image 独立恢复内嵌 kallsyms 表

为什么需要它：
  适配所需的 A 类偏移（符号相对 _text 的偏移）在无 root 设备上读不到
  /proc/kallsyms，但**内嵌在镜像里**。本项目已有一个 Rust 实现
  (ghostlock-app/tools/extract_rs)，本脚本是**独立重写**，用于三方对账。

镜像内布局（6.1 arm64 / CONFIG_KALLSYMS_BASE_RELATIVE=y，**本机镜像实测确认**）：
    [kallsyms_offsets       : N × s32]
    [kallsyms_relative_base : u64]        <- 紧邻 num_syms 之前
    [kallsyms_num_syms      : u32]
    [4 字节填充]
    [kallsyms_names         : 变长]
    [kallsyms_markers       : u32 × (N/256+1)]
    [kallsyms_token_table   : 256 个 NUL 结尾串]
    [kallsyms_token_index   : 256 × u16]

  addr(i) = relative_base + offsets[i]   （offsets[i] < 0 时为绝对地址 -offsets[i]）

用法：
    python kallsyms_extract.py <Image> --out kallsyms.txt
    python kallsyms_extract.py <Image> --check
"""
from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

# 由官方提取器 json 得到的期望偏移，用于交叉校验（--expect 可覆盖）
# 注意：键必须是**真实符号名**，不是 profile 里的字段名。
#   profile.selinux_enforcing   -> 符号 selinux_state
#   profile.slide_nfulnl_logger -> 符号 nfulnl_logger
#   profile.slide_boot_id       -> 符号 sysctl_bootid
#   profile.slide_loggers_0_1   -> 符号 loggers + 8（名字里的 0_1 表示 &loggers[1]）
EXPECT = {
    "init_task": 33420800,
    "init_cred": 33495656,
    "root_task_group": 35415424,
    "selinux_state": 35750864,
    "selinux_blob_sizes": 22755912,
    "security_hook_heads": 22754104,
    "nfulnl_logger": 33368520,
    "loggers": 33368336,
    "sysctl_bootid": 35886168,
}


def mono(img: bytes, pos: int, count: int) -> tuple[int, int] | None:
    """判定 [pos, pos+4*count) 是否为非递减 s32 序列。返回 (first, last)。"""
    if pos < 0 or count <= 0 or pos + 4 * count > len(img):
        return None
    prev = -1
    for i in range(count):
        v = img[pos] | (img[pos + 1] << 8) | (img[pos + 2] << 16) | (img[pos + 3] << 24)
        if v & 0x80000000:
            v -= 1 << 32
        if v < prev:
            return None
        prev = v
        pos += 4
    return (img[pos - 4 * count] | (img[pos - 4 * count + 1] << 8)
            | (img[pos - 4 * count + 2] << 16) | (img[pos - 4 * count + 3] << 24), prev)


def s32(img: bytes, pos: int) -> int:
    v = struct.unpack_from("<i", img, pos)[0]
    return v


def locate(img: bytes, nmin=20000, nmax=400000):
    """以 kallsyms_relative_base 为锚点定位 kallsyms 表。

    布局： [offsets N×s32][relative_base u64][num_syms u32][4 字节 0][names…]
    relative_base 是 `0xffffffc0_xxxxxxxx` 且 8 字节对齐 —— 用其低 4 字节
    `c0 ff ff ff` 做快速筛选，再用"offsets 单调非减"做强校验。

    注：不能拿 `u32 + 00000000` 当锚点 —— num_syms 的高字节往往本身就是 0，
    零 run 会向前延伸，导致锚点错位（本文件早期版本的 bug）。
    """
    marker = b"\xc0\xff\xff\xff"
    i = 0
    checked = 0
    while True:
        m = img.find(marker, i)
        if m < 0:
            return None
        i = m + 1
        rb = m - 4
        if rb < 0 or rb % 8:
            continue
        n = struct.unpack_from("<I", img, rb + 8)[0]
        if not (nmin <= n <= nmax):
            continue
        if img[rb + 12:rb + 16] != b"\x00\x00\x00\x00":
            continue
        off = rb - 4 * n
        if off < 0 or off + 4 * n > len(img):
            continue
        checked += 1
        if mono(img, off, 64) is None:
            continue
        if mono(img, off + 4 * (n - 64), 64) is None:
            continue
        full = mono(img, off, n)
        if full is None:
            continue
        rel = struct.unpack_from("<Q", img, rb)[0]
        return {"n": n, "num_syms_pos": rb + 8, "offsets_pos": off, "rel_base": rel,
                "names_pos": rb + 16, "first": full[0], "last": full[1],
                "candidates_checked": checked}
    return None


def find_token_index(img: bytes, start: int, limit: int = (8 << 20)):
    """u16[256]，index[0]==0、非递减、最大值 <4096。"""
    end = min(len(img) - 512, start + limit)
    pos = start
    while pos < end:
        if img[pos] or img[pos + 1]:
            pos += 2
            continue
        prev = 0
        ok = True
        for i in range(1, 256):
            v = struct.unpack_from("<H", img, pos + 2 * i)[0]
            if v <= prev or v > 4096:      # 必须**严格**递增（每个 token 至少 1 字节）
                ok = False
                break
            prev = v
        if ok:
            return pos
        pos += 2
    return None


def build_token_table(img: bytes, idx_pos: int):
    idx = [struct.unpack_from("<H", img, idx_pos + 2 * i)[0] for i in range(256)]
    for extra in range(1, 128):
        total = idx[255] + extra
        s = idx_pos - total
        if s < 0:
            continue
        ok = idx[0] == 0 and img[idx_pos - 1] == 0
        for i in range(255):
            if not ok:
                break
            if idx[i] >= idx[i + 1] or img[s + idx[i + 1] - 1] != 0:
                ok = False
        if ok:
            toks = []
            for i in range(256):
                e = img.find(b"\x00", s + idx[i], idx_pos)
                toks.append(img[s + idx[i]:e].decode("latin-1"))
            return s, toks
    return None, None


def decode(img: bytes, tab, toks):
    pos, rel, n = tab["names_pos"], tab["rel_base"], tab["n"]
    out = []
    for i in range(n):
        if pos >= len(img):
            break
        ln = img[pos]
        pos += 1
        s = "".join(toks[img[pos + j]] for j in range(ln))
        pos += ln
        off = s32(img, tab["offsets_pos"] + 4 * i)
        addr = rel + off if off >= 0 else -off
        out.append((addr, s[1:] if len(s) > 1 else "", s[0] if s else "?"))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="从 arm64 Image 恢复内嵌 kallsyms")
    ap.add_argument("image")
    ap.add_argument("--out", help="输出 kallsyms 文本（addr type name）")
    ap.add_argument("--expect", help="JSON：{符号: 期望偏移}")
    args = ap.parse_args()

    img = Path(args.image).read_bytes()
    print(f"[*] Image = {len(img)} 字节")

    tab = locate(img)
    if not tab:
        print("[-] 未能定位 kallsyms 表")
        return 1
    print(f"[+] num_syms={tab['n']} @0x{tab['num_syms_pos']:x}  offsets @0x{tab['offsets_pos']:x}  "
          f"relative_base=0x{tab['rel_base']:x}  首/末偏移={tab['first']}/0x{tab['last']:x}")

    idx_pos, ts, toks, scan = None, None, None, tab["names_pos"]
    for _ in range(64):                    # 逐个候选试，直到 token_table 自洽
        cand = find_token_index(img, scan)
        if cand is None:
            break
        ts, toks = build_token_table(img, cand)
        if toks is not None:
            idx_pos = cand
            break
        scan = cand + 2
    if idx_pos is None:
        print("[-] 未找到自洽的 token_table / token_index")
        return 1
    print(f"[+] token_table @0x{ts:x}  token_index @0x{idx_pos:x}")

    syms = decode(img, tab, toks)
    print(f"[+] 解出 {len(syms)} 个符号")

    base = next((a for a, n, _ in syms if n == "_text"), None)
    if base is None:
        base = min(a for a, _, _ in syms)
        print("[!] 未找到 _text，以最小地址为基准")
    print(f"[+] _text = 0x{base:x}")

    want = dict(EXPECT)
    if args.expect:
        import json
        want = json.loads(Path(args.expect).read_text(encoding="utf-8"))
    print(f"\n{'符号':<24}{'本工具偏移':>14}{'期望偏移':>14}   一致")
    ok = bad = 0
    for k, v in want.items():
        got = next((a - base for a, n, _ in syms if n == k), None)
        if got is None:
            print(f"{k:<24}{'未找到':>14}{v:>14}   --")
            bad += 1
            continue
        same = got == v
        ok += same
        bad += (not same)
        print(f"{k:<24}{got:>14}{v:>14}   {'OK' if same else '<<< 不一致'}")
    print(f"\n一致 {ok} / 不一致 {bad}")

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            for addr, name, typ in syms:
                f.write(f"{addr:016x} {typ} {name}\n")
        print(f"[+] 已写出 {args.out}（{len(syms)} 行）")
    return 0 if bad == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
