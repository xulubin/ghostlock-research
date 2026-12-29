#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ota_extract.py — extract selected partition images **on demand** from a full Xiaomi/OEM OTA zip

Principle (equivalent to GhostLock's OtaPayloadExtractor, but pure Python and offline-auditable):
  1. HTTP Range read the EOCD / central directory at the end of the zip -> locate payload.bin's absolute offset in the zip;
  2. Range read the head of payload.bin (a few MB) -> parse update_engine's DeltaArchiveManifest;
  3. Only for the partitions this tool cares about, compute the data spans of their ops -> Range read those
     blocks (automatically merging adjacent spans);
  4. Decompress per op type (REPLACE / REPLACE_BZ / REPLACE_XZ / ZERO) -> assemble per dst_extents;
  5. **Validate at each level** with op.data_sha256_hash and new_partition_info.hash from the manifest.

This way extracting boot / xbl_config takes only about 10 MB of traffic instead of the whole 6 GB package.

Usage:
  python ota_extract.py <OTA_URL_or_local_zip> --parts boot,xbl_config --outdir 03-artifacts/rom
  python ota_extract.py <URL> --list          # list the partition table only, do not download data
"""
from __future__ import annotations

import argparse
import bz2
import hashlib
import io
import lzma
import struct
import sys
import time
from pathlib import Path

import requests

UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}
BLOCK = 4096

OP_TYPES = {
    0: "REPLACE", 1: "REPLACE_BZ", 2: "MOVE", 3: "BSDIFF", 4: "SOURCE_COPY",
    5: "SOURCE_BSDIFF", 6: "ZERO", 7: "DISCARD", 8: "REPLACE_XZ",
    9: "PUFFDIFF", 10: "BROTLI_BSDIFF", 11: "ZUCCHINI", 12: "LZ4DIFF_BSDIFF",
}


# ---------------------------------------------------------------- transport layer
class RangeHttp:
    """Range reads against a remote zip; tracks traffic."""

    def __init__(self, url: str, session: requests.Session | None = None):
        self.url = url
        self.s = session or requests.Session()
        self.s.headers.update(UA)
        head = self.s.head(url, timeout=30, allow_redirects=True)
        head.raise_for_status()
        self.size = int(head.headers["Content-Length"])
        self.bytes_read = 0

    def read(self, offset: int, length: int, retries: int = 4) -> bytes:
        end = min(offset + length, self.size) - 1
        if end < offset:
            return b""
        last = None
        for attempt in range(retries):
            try:
                r = self.s.get(self.url, headers={"Range": f"bytes={offset}-{end}"},
                               timeout=180)
                r.raise_for_status()
                self.bytes_read += len(r.content)
                return r.content
            except Exception as e:  # noqa: BLE001
                last = e
                time.sleep(1.5 * (attempt + 1))
        raise RuntimeError(f"Range read failed @0x{offset:x}+{length}: {last}")


class LocalZip:
    """A zip already downloaded locally."""

    def __init__(self, path: Path):
        self.path = path
        self.size = path.stat().st_size
        self.bytes_read = 0
        self._fh = path.open("rb")

    def read(self, offset: int, length: int, **_kw) -> bytes:
        self._fh.seek(offset)
        data = self._fh.read(length)
        self.bytes_read += len(data)
        return data


# ---------------------------------------------------------------- minimal protobuf parsing
def varint(b: bytes, i: int):
    v = s = 0
    while True:
        x = b[i]
        i += 1
        v |= (x & 0x7F) << s
        s += 7
        if not x & 0x80:
            return v, i


def fields(b: bytes):
    i = 0
    n = len(b)
    while i < n:
        try:
            key, i = varint(b, i)
        except IndexError:
            return
        fn, wt = key >> 3, key & 7
        if wt == 0:
            v, i = varint(b, i)
            yield fn, 0, v
        elif wt == 2:
            ln, i = varint(b, i)
            yield fn, 2, b[i:i + ln]
            i += ln
        elif wt == 5:
            yield fn, 5, b[i:i + 4]
            i += 4
        elif wt == 1:
            yield fn, 1, b[i:i + 8]
            i += 8
        else:
            return


# ---------------------------------------------------------------- zip location
def locate_payload(z: RangeHttp | LocalZip) -> tuple[int, int]:
    """Return (absolute offset of payload.bin data within the zip, payload.bin length)."""
    tail_len = min(1 << 20, z.size)
    tail = z.read(z.size - tail_len, tail_len)
    base = z.size - tail_len
    p = tail.rfind(b"PK\x05\x06")
    if p < 0:
        raise RuntimeError("EOCD not found")
    n, cd_size, cd_off = struct.unpack_from("<HII", tail, p + 10)
    if n == 0xFFFF or cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF:
        q = tail.rfind(b"PK\x06\x06")
        if q < 0:
            raise RuntimeError("ZIP64 EOCD missing")
        n, cd_size, cd_off = struct.unpack_from("<QQQ", tail, q + 32)
    cd = z.read(cd_off, cd_size)
    i = 0
    while i < len(cd) and cd[i:i + 4] == b"PK\x01\x02":
        csz, usz = struct.unpack_from("<II", cd, i + 20)
        nlen, elen, clen = struct.unpack_from("<HHH", cd, i + 28)
        lho = struct.unpack_from("<I", cd, i + 42)[0]
        name = cd[i + 46:i + 46 + nlen].decode("utf-8", "replace")
        extra = cd[i + 46 + nlen:i + 46 + nlen + elen]
        if csz == 0xFFFFFFFF or usz == 0xFFFFFFFF:
            j = 0
            while j + 4 <= len(extra):
                hid, hsz = struct.unpack_from("<HH", extra, j)
                if hid == 0x0001:
                    k = j + 4
                    if usz == 0xFFFFFFFF:
                        usz, k = struct.unpack_from("<Q", extra, k)[0], k + 8
                    if csz == 0xFFFFFFFF:
                        csz = struct.unpack_from("<Q", extra, k)[0]
                    break
                j += 4 + hsz
        if name == "payload.bin":
            lh = z.read(lho, 30)
            ln, le = struct.unpack_from("<HH", lh, 26)
            return lho + 30 + ln + le, (csz if csz != 0xFFFFFFFF else usz)
        i += 46 + nlen + elen + clen
    raise RuntimeError("no payload.bin in the zip")


# ---------------------------------------------------------------- payload manifest
class Partition:
    def __init__(self, name: str, size: int, part_hash: bytes, ops: list):
        self.name, self.size, self.hash, self.ops = name, size, part_hash, ops

    @property
    def data_len(self) -> int:
        return sum(o["len"] for o in self.ops)


def parse_manifest(payload_head: bytes) -> tuple[int, dict[str, Partition]]:
    if payload_head[:4] != b"CrAU":
        raise RuntimeError("not an update_engine payload (magic mismatch)")
    _ver, msize = struct.unpack_from(">QQ", payload_head, 4)
    sigs = struct.unpack_from(">I", payload_head, 20)[0]
    man = payload_head[24:24 + msize]
    data_start = 24 + msize + sigs
    parts: dict[str, Partition] = {}
    for fn, wt, val in fields(man):
        if fn != 13 or wt != 2:
            continue
        name, size, phash, ops = "?", 0, b"", []
        for f2, w2, v2 in fields(val):
            if f2 == 1 and w2 == 2:
                name = v2.decode("utf-8", "replace")
            elif f2 == 7 and w2 == 2:                       # new_partition_info
                for f3, w3, v3 in fields(v2):
                    if f3 == 1 and w3 == 0:
                        size = v3
                    elif f3 == 2 and w3 == 2:
                        phash = v3
            elif f2 == 8 and w2 == 2:                       # operations
                t = do = dl = 0
                sha = b""
                extents = []
                for f3, w3, v3 in fields(v2):
                    if f3 == 1 and w3 == 0:
                        t = v3
                    elif f3 == 2 and w3 == 0:
                        do = v3
                    elif f3 == 3 and w3 == 0:
                        dl = v3
                    elif f3 == 6 and w3 == 2:               # dst_extents
                        sb = nb = 0
                        for f4, _, v4 in fields(v3):
                            if f4 == 1:
                                sb = v4
                            elif f4 == 2:
                                nb = v4
                        extents.append((sb * BLOCK, nb * BLOCK))
                    elif f3 == 8 and w3 == 2:
                        sha = v3
                ops.append({"type": t, "off": do, "len": dl,
                            "extents": extents, "sha": sha})
        parts[name] = Partition(name, size, phash, ops)
    return data_start, parts


# ---------------------------------------------------------------- assembly
def decompress(op_type: int, blob: bytes, want: int) -> bytes:
    if op_type == 6:                                        # ZERO
        return b"\x00" * want
    if op_type == 0:                                        # REPLACE
        return blob
    if op_type == 1:                                        # REPLACE_BZ
        return bz2.decompress(blob)
    if op_type == 8:                                        # REPLACE_XZ
        return lzma.decompress(blob)
    raise RuntimeError(f"unsupported op type {OP_TYPES.get(op_type, op_type)}")


def build_image(z, payload_data_start: int, data_start: int, part: Partition,
                verbose: bool = True) -> bytes:
    # 1) Only fetch the spans this partition needs, merging adjacent/overlapping ones
    spans = []
    for o in part.ops:
        if o["len"] > 0:
            a = payload_data_start + data_start + o["off"]
            spans.append([a, a + o["len"], o])
    spans.sort()
    merged = []
    for a, b, o in spans:
        if merged and a - merged[-1][1] <= (1 << 18):       # merge when the gap is <256KB
            merged[-1][1] = max(merged[-1][1], b)
            merged[-1][2].append(o)
            continue
        merged.append([a, b, [o]])
    if verbose:
        need = sum(b - a for a, b, _ in merged)
        print(f"    [i] {part.name}: {len(spans)} ops -> merged into {len(merged)} requests, "
              f"{need/1048576:.2f} MB total")

    # 2) Fetch
    cache: dict[int, bytes] = {}
    for a, b, _ in merged:
        cache[a] = z.read(a, b - a)

    # 3) Decompress + place per extents
    buf = bytearray(part.size)
    filled = 0
    for o in part.ops:
        t = o["type"]
        raw = b""
        if o["len"] > 0:
            start = payload_data_start + data_start + o["off"]
            for a, b, _ in merged:
                if a <= start and start + o["len"] <= b:
                    raw = cache[a][start - a:start - a + o["len"]]
                    break
            if not raw:
                raise RuntimeError(f"{part.name}: op data is not within the fetched spans")
        want = sum(e[1] for e in o["extents"]) or (o["len"] and 0)
        # data_sha256_hash is the hash of the **compressed raw blob** (confirmed on real device data)
        if o["sha"] and hashlib.sha256(raw).digest() != o["sha"]:
            raise RuntimeError(f"{part.name}: op raw blob sha256 mismatch (data corrupted)")
        data = decompress(t, raw, want)
        pos = 0
        for estart, elen in o["extents"]:
            if estart + elen > len(buf):
                raise RuntimeError(f"{part.name}: extent out of bounds")
            buf[estart:estart + elen] = data[pos:pos + elen]
            pos += elen
        filled += pos
    return bytes(buf)


def main() -> int:
    ap = argparse.ArgumentParser(description="Extract partition images from an OTA zip on demand")
    ap.add_argument("source", help="http(s) URL or local path of the OTA zip")
    ap.add_argument("--parts", default="boot,xbl_config", help="partitions to extract (comma-separated)")
    ap.add_argument("--outdir", default="03-artifacts/rom", help="output directory")
    ap.add_argument("--list", action="store_true", help="list the partition table only")
    ap.add_argument("--pick", default="", help="only list partitions whose name contains this substring (for --list)")
    args = ap.parse_args()

    src = args.source
    if src.startswith("http"):
        z = RangeHttp(src)
        print(f"[*] remote zip: {z.size} bytes ({z.size/2**30:.2f} GiB)")
    else:
        z = LocalZip(Path(src))
        print(f"[*] local zip: {z.size} bytes")

    payload_off, payload_len = locate_payload(z)
    print(f"[*] payload.bin @ zip+0x{payload_off:x}, length {payload_len} "
          f"({payload_len/2**30:.2f} GiB)")

    head = z.read(payload_off, 6 << 20)
    data_start, parts = parse_manifest(head)
    print(f"[*] manifest parsed: {len(parts)} partitions; data area start (in payload) 0x{data_start:x}")

    if args.list:
        print(f"\n{'partition':<18}{'ops':>6}{'data(MB)':>11}  types")
        for p in sorted(parts.values(), key=lambda x: -x.data_len):
            if args.pick and args.pick not in p.name:
                continue
            types = sorted({OP_TYPES.get(o['type'], o['type']) for o in p.ops})
            print(f"{p.name:<18}{len(p.ops):>6}{p.data_len/1048576:>11.2f}  {','.join(types)}")
        return 0

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    wanted = [s.strip() for s in args.parts.split(",") if s.strip()]

    rc = 0
    for name in wanted:
        p = parts.get(name)
        if p is None:
            print(f"[-] partition does not exist: {name}")
            rc = 1
            continue
        print(f"\n[*] extracting {name} (target size {p.size} bytes, {p.size/1048576:.1f} MB)")
        img = build_image(z, payload_off, data_start, p)
        if p.hash:
            got = hashlib.sha256(img).digest()
            ok = got == p.hash
            print(f"    [{'OK' if ok else '!!'}] whole-partition sha256 "
                  f"{'matches' if ok else 'does not match'} ({got.hex()[:16]}…)")
            if not ok:
                rc = 1
        dst = outdir / f"{name}.img"
        dst.write_bytes(img)
        print(f"    [+] wrote {dst} ({dst.stat().st_size} bytes)")

    print(f"\n[*] total network read {z.bytes_read/1048576:.2f} MB")
    return rc


if __name__ == "__main__":
    sys.exit(main())
