#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
kallsyms_extract.py — recover the embedded kallsyms table independently from a raw arm64 Image

Why this is needed:
  The Class A offsets needed for adaptation (symbol offsets relative to _text) cannot be read
  from /proc/kallsyms on a non-root device, but they are **embedded in the image**. The project
  already has a Rust implementation (ghostlock-app/tools/extract_rs); this script is an
  **independent rewrite** used for three-way reconciliation.

Layout in the image (6.1 arm64 / CONFIG_KALLSYMS_BASE_RELATIVE=y, **verified on-device with this image**):
    [kallsyms_offsets       : N x s32]
    [kallsyms_relative_base : u64]        <- immediately before num_syms
    [kallsyms_num_syms      : u32]
    [4 bytes padding]
    [kallsyms_names         : variable length]
    [kallsyms_markers       : u32 x (N/256+1)]
    [kallsyms_token_table   : 256 NUL-terminated strings]
    [kallsyms_token_index   : 256 x u16]

  addr(i) = relative_base + offsets[i]   (when offsets[i] < 0, it is the absolute address -offsets[i])

Usage:
    python kallsyms_extract.py <Image> --out kallsyms.txt
    python kallsyms_extract.py <Image> --check
"""
from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

# Expected offsets taken from the official extractor JSON, used for cross-checking (--expect can override)
# Note: keys must be **real symbol names**, not the field names in the profile.
#   profile.selinux_enforcing   -> symbol selinux_state
#   profile.slide_nfulnl_logger -> symbol nfulnl_logger
#   profile.slide_boot_id       -> symbol sysctl_bootid
#   profile.slide_loggers_0_1   -> symbol loggers + 8 (the 0_1 in the name means &loggers[1])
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
    """Check whether [pos, pos+4*count) is a non-decreasing s32 sequence. Returns (first, last)."""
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
    """Locate the kallsyms table using kallsyms_relative_base as the anchor.

    Layout: [offsets N x s32][relative_base u64][num_syms u32][4 bytes of 0][names...]
    relative_base is `0xffffffc0_xxxxxxxx` and 8-byte aligned -- use its low 4 bytes
    `c0 ff ff ff` for a quick filter, then use "offsets monotonically non-decreasing" as a strong check.

    Note: you cannot use `u32 + 00000000` as the anchor -- the high byte of num_syms is often itself 0,
    so the zero run extends backwards and misaligns the anchor (a bug in early versions of this file).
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
    """u16[256], index[0]==0, non-decreasing, max value <4096."""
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
            if v <= prev or v > 4096:      # must be **strictly** increasing (each token is at least 1 byte)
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
    ap = argparse.ArgumentParser(description="Recover embedded kallsyms from an arm64 Image")
    ap.add_argument("image")
    ap.add_argument("--out", help="output kallsyms text (addr type name)")
    ap.add_argument("--expect", help="JSON: {symbol: expected offset}")
    args = ap.parse_args()

    img = Path(args.image).read_bytes()
    print(f"[*] Image = {len(img)} bytes")

    tab = locate(img)
    if not tab:
        print("[-] failed to locate the kallsyms table")
        return 1
    print(f"[+] num_syms={tab['n']} @0x{tab['num_syms_pos']:x}  offsets @0x{tab['offsets_pos']:x}  "
          f"relative_base=0x{tab['rel_base']:x}  first/last offset={tab['first']}/0x{tab['last']:x}")

    idx_pos, ts, toks, scan = None, None, None, tab["names_pos"]
    for _ in range(64):                    # try candidates one by one until token_table is self-consistent
        cand = find_token_index(img, scan)
        if cand is None:
            break
        ts, toks = build_token_table(img, cand)
        if toks is not None:
            idx_pos = cand
            break
        scan = cand + 2
    if idx_pos is None:
        print("[-] no self-consistent token_table / token_index found")
        return 1
    print(f"[+] token_table @0x{ts:x}  token_index @0x{idx_pos:x}")

    syms = decode(img, tab, toks)
    print(f"[+] decoded {len(syms)} symbols")

    base = next((a for a, n, _ in syms if n == "_text"), None)
    if base is None:
        base = min(a for a, _, _ in syms)
        print("[!] _text not found, using the minimum address as the base")
    print(f"[+] _text = 0x{base:x}")

    want = dict(EXPECT)
    if args.expect:
        import json
        want = json.loads(Path(args.expect).read_text(encoding="utf-8"))
    print(f"\n{'symbol':<24}{'this tool':>14}{'expected':>14}   match")
    ok = bad = 0
    for k, v in want.items():
        got = next((a - base for a, n, _ in syms if n == k), None)
        if got is None:
            print(f"{k:<24}{'not found':>14}{v:>14}   --")
            bad += 1
            continue
        same = got == v
        ok += same
        bad += (not same)
        print(f"{k:<24}{got:>14}{v:>14}   {'OK' if same else '<<< MISMATCH'}")
    print(f"\nmatch {ok} / mismatch {bad}")

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            for addr, name, typ in syms:
                f.write(f"{addr:016x} {typ} {name}\n")
        print(f"[+] wrote {args.out} ({len(syms)} lines)")
    return 0 if bad == 0 else 2


if __name__ == "__main__":
    sys.exit(main())
