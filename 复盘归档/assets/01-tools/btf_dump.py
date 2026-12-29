#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
btf_dump.py — Pure-Python BTF (BPF Type Format) parser

Why this is needed:
    The "Class B offsets" (struct field offsets) that GhostLock is adapted with
    are extracted with `bpftool` in the reference workflow, and bpftool has no
    native build on Windows. This script parses the
    `/sys/kernel/btf/vmlinux` pulled from the device directly (GKI kernels ship
    BTF), and produces offline, locally, the field offsets of
    task_struct / rt_mutex_waiter / file_operations / cred / scm ... that all
    forged structs require.

BTF spec: Documentation/bpf/btf.rst (in the Linux tree)

Usage:
    python btf_dump.py vmlinux.btf --struct task_struct
    python btf_dump.py vmlinux.btf --struct rt_mutex_waiter --json out.json
    python btf_dump.py vmlinux.btf --structs         # batch-dump the watch list
    python btf_dump.py vmlinux.btf --list-structs    # list all struct names
    python btf_dump.py --selftest                    # synthetic-BTF self-test (no device needed)
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path

BTF_MAGIC = 0xEB9F
BTF_HEADER_FMT = "<HBBIIIII"  # magic, version, flags, hdr_len, type_off, type_len, str_off, str_len

# kind number -> name (BTF_KIND_*)
KIND_NAMES = {
    0: "UNKN", 1: "INT", 2: "PTR", 3: "ARRAY", 4: "STRUCT", 5: "UNION",
    6: "ENUM", 7: "FWD", 8: "TYPEDEF", 9: "VOLATILE", 10: "CONST",
    11: "RESTRICT", 12: "FUNC", 13: "FUNC_PROTO", 14: "VAR", 15: "DATASEC",
    16: "FLOAT", 17: "DECL_TAG", 18: "TYPE_TAG", 19: "ENUM64",
}

# Structs to dump field by field (from the forged-struct list in the Kanxue adaptation post + the IonStack consumer surface)
DEFAULT_STRUCTS = [
    "task_struct",
    "rt_mutex_waiter",
    "rt_mutex_base",
    "rt_waiter_node",
    "file_operations",
    "cred",
    "pipe_buffer",
    "pipe_inode_info",
    "miscdevice",
    "selinux_state",
    "seccomp",
    "page",
    "inet6_protocol",
    "ctl_table",
]


@dataclass
class BtfType:
    id: int
    name_off: int
    info: int
    size_or_type: int
    members: list = field(default_factory=list)   # (name_off, type_id, bit_off, bit_size)
    array: tuple | None = None                    # (elem_type, index_type, nelems)
    encoding: int | None = None

    @property
    def kind(self) -> int:
        return (self.info >> 24) & 0x1F

    @property
    def vlen(self) -> int:
        return self.info & 0xFFFF

    @property
    def kind_flag(self) -> int:
        return (self.info >> 31) & 1

    @property
    def kind_name(self) -> str:
        return KIND_NAMES.get(self.kind, f"KIND{self.kind}")


class BTF:
    def __init__(self, blob: bytes):
        if len(blob) < 24:
            raise ValueError("file too short, not a BTF blob")
        (magic, version, flags, hdr_len,
         type_off, type_len, str_off, str_len) = struct.unpack_from(BTF_HEADER_FMT, blob, 0)
        if magic != BTF_MAGIC:
            raise ValueError(f"magic mismatch: 0x{magic:04x} (expected 0x{BTF_MAGIC:04x})")
        self.version = version
        self.flags = flags
        self.strs = blob[hdr_len + str_off: hdr_len + str_off + str_len]
        self.types: list[BtfType | None] = [None]  # index 0 is reserved for void
        self._parse(blob[hdr_len + type_off: hdr_len + type_off + type_len])

    # ------------------------------------------------------------ basic accessors
    def str_at(self, off: int) -> str:
        if off == 0 or off >= len(self.strs):
            return ""
        end = self.strs.find(b"\x00", off)
        if end < 0:
            end = len(self.strs)
        return self.strs[off:end].decode("utf-8", errors="replace")

    def _parse(self, b: bytes) -> None:
        pos, n, tid = 0, len(b), 1
        while pos + 12 <= n:
            name_off, info, sot = struct.unpack_from("<III", b, pos)
            pos += 12
            t = BtfType(tid, name_off, info, sot)
            kind, vlen, kf = t.kind, t.vlen, t.kind_flag

            if kind == 1:                                          # INT
                t.encoding = struct.unpack_from("<I", b, pos)[0]
                pos += 4
            elif kind == 3:                                        # ARRAY
                t.array = struct.unpack_from("<III", b, pos)
                pos += 12
            elif kind in (4, 5):                                   # STRUCT / UNION
                for _ in range(vlen):
                    m_name, m_type, m_off = struct.unpack_from("<III", b, pos)
                    pos += 12
                    if kf:  # bitfield: low 24 bits = bit offset, high 8 bits = bit width
                        bit_off, bit_size = m_off & 0xFFFFFF, (m_off >> 24) & 0xFF
                    else:
                        bit_off, bit_size = m_off, 0
                    t.members.append((m_name, m_type, bit_off, bit_size))
            elif kind == 6:                                        # ENUM
                pos += 8 * vlen
            elif kind == 13:                                       # FUNC_PROTO
                pos += 8 * vlen
            elif kind == 14:                                       # VAR
                pos += 4
            elif kind == 15:                                       # DATASEC
                pos += 12 * vlen
            elif kind == 17:                                       # DECL_TAG
                pos += 4
            elif kind == 19:                                       # ENUM64
                pos += 12 * vlen
            # PTR/FWD/TYPEDEF/VOLATILE/CONST/RESTRICT/FUNC/FLOAT/TYPE_TAG: no extra data

            self.types.append(t)
            tid += 1

    # ------------------------------------------------------------ type resolution
    def resolve_name(self, type_id: int, depth: int = 0) -> str:
        if depth > 16:
            return "..."
        if type_id == 0:
            return "void"
        if type_id >= len(self.types) or self.types[type_id] is None:
            return f"<bad #{type_id}>"
        t = self.types[type_id]  # type: ignore[assignment]
        name = self.str_at(t.name_off)
        if t.kind in (8, 9, 10, 11, 18):                 # typedef / qualifiers / type_tag
            return name or self.resolve_name(t.size_or_type, depth + 1)
        if t.kind == 2:                                  # PTR
            return self.resolve_name(t.size_or_type, depth + 1) + " *"
        if t.kind == 3 and t.array:                      # ARRAY
            return f"{self.resolve_name(t.array[0], depth + 1)}[{t.array[2]}]"
        if t.kind == 4:
            return f"struct {name}"
        if t.kind == 5:
            return f"union {name}"
        return name or t.kind_name

    def by_name(self, kind: int, name: str) -> BtfType | None:
        for t in self.types:
            if t and t.kind == kind and self.str_at(t.name_off) == name:
                return t
        return None

    def list_structs(self) -> list[str]:
        return sorted(
            self.str_at(t.name_off)
            for t in self.types
            if t and t.kind == 4 and self.str_at(t.name_off)
        )

    # ------------------------------------------------------------ dump
    def dump_struct(self, name: str) -> dict | None:
        t = self.by_name(4, name)
        if t is None:
            return None
        members = []
        for m_name_off, m_type, bit_off, bit_size in t.members:
            members.append({
                "name": self.str_at(m_name_off),
                "byte_off": bit_off // 8,
                "byte_off_hex": f"0x{bit_off // 8:x}",
                "bit_off": bit_off,
                "bit_size": bit_size,
                "type": self.resolve_name(m_type),
            })
        return {"struct": name, "size": t.size_or_type,
                "size_hex": f"0x{t.size_or_type:x}", "members": members}


# ---------------------------------------------------------------- output
def print_struct(d: dict) -> None:
    print(f"struct {d['struct']}  size={d['size_hex']} ({d['size']} bytes)")
    print(f"  {'offset':>8}  {'field':<32} type")
    for m in d["members"]:
        bits = f" :{m['bit_size']}" if m["bit_size"] else ""
        flag = "  <-- bitfield" if m["bit_size"] else ""
        print(f"  {m['byte_off_hex']:>8}  {m['name'] + bits:<32} {m['type']}{flag}")


# ---------------------------------------------------------------- self-test
def _build_selftest_btf() -> bytes:
    """Build a minimal synthetic BTF (with an rt_mutex_waiter layout) for offline parser validation."""
    strs = bytearray(b"\x00")
    off: dict[str, int] = {}

    def s(x: str) -> int:
        if x not in off:
            off[x] = len(strs)
            strs.extend(x.encode("utf-8") + b"\x00")
        return off[x]

    INT, STRUCT, PTR = 1, 4, 2
    types = bytearray()

    def add(name_off, kind, vlen, size_or_type, extra=b""):
        types.extend(struct.pack("<III", name_off, (kind << 24) | (vlen & 0xFFFF), size_or_type))
        types.extend(extra)

    def member(nm, ty, bit_off):
        return struct.pack("<III", s(nm), ty, bit_off)

    # #1 int
    add(s("int"), INT, 0, 4, struct.pack("<I", 32))
    # #2 struct rb_node (24 bytes: 3 x 8)
    add(s("rb_node"), STRUCT, 3, 24,
        member("__rb_parent_color", 1, 0) + member("rb_right", 1, 64) + member("rb_left", 1, 128))
    # #3 struct rt_mutex_waiter (0x70), layout matches a 6.6 GKI BTF measured on device
    add(s("rt_mutex_waiter"), STRUCT, 6, 0x70,
        member("tree", 2, 0x00 * 8) + member("pi_tree", 2, 0x28 * 8) +
        member("task", 2, 0x50 * 8) + member("lock", 2, 0x58 * 8) +
        member("wake_state", 1, 0x60 * 8) + member("ww_ctx", 2, 0x68 * 8))

    header = struct.pack(BTF_HEADER_FMT, BTF_MAGIC, 1, 0, 24,
                         0, len(types), len(types), len(strs))
    return bytes(header + types + strs)


def selftest() -> int:
    blob = _build_selftest_btf()
    btf = BTF(blob)
    print("[*] synthetic BTF parsed, type count =", len(btf.types) - 1)
    d = btf.dump_struct("rt_mutex_waiter")
    assert d is not None, "rt_mutex_waiter not found"
    got = {m["name"]: m["byte_off"] for m in d["members"]}
    expect = {"tree": 0x00, "pi_tree": 0x28, "task": 0x50,
              "lock": 0x58, "wake_state": 0x60, "ww_ctx": 0x68}
    print_struct(d)
    assert got == expect, f"offset mismatch: got={got} expect={expect}"
    assert d["size"] == 0x70, f"size mismatch: {d['size']:#x}"
    print("\n[+] SELFTEST PASS — BTF parser and rt_mutex_waiter layout check passed")
    return 0


# ---------------------------------------------------------------- main
def main() -> int:
    ap = argparse.ArgumentParser(description="Pure-Python BTF struct offset extractor")
    ap.add_argument("btf", nargs="?", help="path to vmlinux.btf")
    ap.add_argument("--struct", action="append", default=[], help="struct name to dump (repeatable)")
    ap.add_argument("--structs", action="store_true", help="dump the built-in watch list")
    ap.add_argument("--list-structs", action="store_true", help="list all struct names")
    ap.add_argument("--json", help="write results to a JSON file")
    ap.add_argument("--selftest", action="store_true", help="synthetic-BTF self-test")
    args = ap.parse_args()

    if args.selftest:
        return selftest()
    if not args.btf:
        ap.error("vmlinux.btf is required, or use --selftest")
    if not Path(args.btf).exists():
        ap.error(f"file does not exist: {args.btf}")

    btf = BTF(Path(args.btf).read_bytes())
    print(f"[*] BTF version={btf.version} types={len(btf.types) - 1} strings={len(btf.strs)}")

    if args.list_structs:
        names = btf.list_structs()
        print(f"[*] {len(names)} structs in total")
        for n in names:
            print(n)
        return 0

    want = list(args.struct)
    if args.structs or not want:
        want = DEFAULT_STRUCTS

    results, missing = [], []
    for name in want:
        d = btf.dump_struct(name)
        if d is None:
            missing.append(name)
            print(f"\n[-] struct {name} not found")
            continue
        print()
        print_struct(d)
        results.append(d)

    if missing:
        print(f"\n[!] {len(missing)} structs missing: {', '.join(missing)}")
        print("    (some structs may not exist under certain configs, e.g. selinux / ashmem not enabled)")

    if args.json:
        Path(args.json).write_text(
            json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"\n[+] wrote {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
