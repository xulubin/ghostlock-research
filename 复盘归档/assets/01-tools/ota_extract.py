#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ota_extract.py — 从 Xiaomi/OEM 全量 OTA zip 中**按需**提取指定分区镜像

原理（与 GhostLock 的 OtaPayloadExtractor 等价，但纯 Python、可离线审计）：
  1. HTTP Range 读 zip 尾部的 EOCD / 中央目录 → 定位 payload.bin 在 zip 内的绝对偏移；
  2. Range 读 payload.bin 头部（几 MB）→ 解析 update_engine 的 DeltaArchiveManifest；
  3. 只对本工具关心的分区，计算其 ops 的数据区间 → Range 读这些块（自动合并相邻区间）；
  4. 按 op 类型解压（REPLACE / REPLACE_BZ / REPLACE_XZ / ZERO）→ 按 dst_extents 拼装；
  5. 用 manifest 里的 op.data_sha256_hash 与 new_partition_info.hash 做**逐级校验**。

这样提取 boot / xbl_config 只需要约 10 MB 流量，而不是整个 6 GB 包。

用法：
  python ota_extract.py <OTA_URL_或_本地zip> --parts boot,xbl_config --outdir 03-artifacts/rom
  python ota_extract.py <URL> --list          # 只列分区表，不下载数据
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


# ---------------------------------------------------------------- 传输层
class RangeHttp:
    """对远端 zip 做 Range 读取；统计流量。"""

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
        raise RuntimeError(f"Range 读取失败 @0x{offset:x}+{length}: {last}")


class LocalZip:
    """本地已下载的 zip。"""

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


# ---------------------------------------------------------------- protobuf 极简解析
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


# ---------------------------------------------------------------- zip 定位
def locate_payload(z: RangeHttp | LocalZip) -> tuple[int, int]:
    """返回 (payload.bin 数据在 zip 内的绝对偏移, payload.bin 长度)。"""
    tail_len = min(1 << 20, z.size)
    tail = z.read(z.size - tail_len, tail_len)
    base = z.size - tail_len
    p = tail.rfind(b"PK\x05\x06")
    if p < 0:
        raise RuntimeError("找不到 EOCD")
    n, cd_size, cd_off = struct.unpack_from("<HII", tail, p + 10)
    if n == 0xFFFF or cd_size == 0xFFFFFFFF or cd_off == 0xFFFFFFFF:
        q = tail.rfind(b"PK\x06\x06")
        if q < 0:
            raise RuntimeError("ZIP64 EOCD 缺失")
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
    raise RuntimeError("zip 中没有 payload.bin")


# ---------------------------------------------------------------- payload manifest
class Partition:
    def __init__(self, name: str, size: int, part_hash: bytes, ops: list):
        self.name, self.size, self.hash, self.ops = name, size, part_hash, ops

    @property
    def data_len(self) -> int:
        return sum(o["len"] for o in self.ops)


def parse_manifest(payload_head: bytes) -> tuple[int, dict[str, Partition]]:
    if payload_head[:4] != b"CrAU":
        raise RuntimeError("不是 update_engine payload（magic 不符）")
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


# ---------------------------------------------------------------- 组装
def decompress(op_type: int, blob: bytes, want: int) -> bytes:
    if op_type == 6:                                        # ZERO
        return b"\x00" * want
    if op_type == 0:                                        # REPLACE
        return blob
    if op_type == 1:                                        # REPLACE_BZ
        return bz2.decompress(blob)
    if op_type == 8:                                        # REPLACE_XZ
        return lzma.decompress(blob)
    raise RuntimeError(f"不支持的 op 类型 {OP_TYPES.get(op_type, op_type)}")


def build_image(z, payload_data_start: int, data_start: int, part: Partition,
                verbose: bool = True) -> bytes:
    # 1) 只取本分区需要的区间，合并相邻/交叠
    spans = []
    for o in part.ops:
        if o["len"] > 0:
            a = payload_data_start + data_start + o["off"]
            spans.append([a, a + o["len"], o])
    spans.sort()
    merged = []
    for a, b, o in spans:
        if merged and a - merged[-1][1] <= (1 << 18):       # 间隔 <256KB 就合并
            merged[-1][1] = max(merged[-1][1], b)
            merged[-1][2].append(o)
            continue
        merged.append([a, b, [o]])
    if verbose:
        need = sum(b - a for a, b, _ in merged)
        print(f"    [i] {part.name}: {len(spans)} 个 op → 合并为 {len(merged)} 次请求, "
              f"共 {need/1048576:.2f} MB")

    # 2) 抓取
    cache: dict[int, bytes] = {}
    for a, b, _ in merged:
        cache[a] = z.read(a, b - a)

    # 3) 解压 + 按 extents 落位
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
                raise RuntimeError(f"{part.name}: op 数据不在已抓取区间内")
        want = sum(e[1] for e in o["extents"]) or (o["len"] and 0)
        # data_sha256_hash 是**压缩态原始 blob** 的哈希（已在真机数据上实测确认）
        if o["sha"] and hashlib.sha256(raw).digest() != o["sha"]:
            raise RuntimeError(f"{part.name}: op 原始 blob sha256 不匹配（数据损坏）")
        data = decompress(t, raw, want)
        pos = 0
        for estart, elen in o["extents"]:
            if estart + elen > len(buf):
                raise RuntimeError(f"{part.name}: extent 越界")
            buf[estart:estart + elen] = data[pos:pos + elen]
            pos += elen
        filled += pos
    return bytes(buf)


def main() -> int:
    ap = argparse.ArgumentParser(description="按需从 OTA zip 提取分区镜像")
    ap.add_argument("source", help="OTA zip 的 http(s) URL 或本地路径")
    ap.add_argument("--parts", default="boot,xbl_config", help="要提取的分区（逗号分隔）")
    ap.add_argument("--outdir", default="03-artifacts/rom", help="输出目录")
    ap.add_argument("--list", action="store_true", help="只列分区表")
    ap.add_argument("--pick", default="", help="分区名包含该子串才列出（--list 用）")
    args = ap.parse_args()

    src = args.source
    if src.startswith("http"):
        z = RangeHttp(src)
        print(f"[*] 远端 zip: {z.size} 字节 ({z.size/2**30:.2f} GiB)")
    else:
        z = LocalZip(Path(src))
        print(f"[*] 本地 zip: {z.size} 字节")

    payload_off, payload_len = locate_payload(z)
    print(f"[*] payload.bin @ zip+0x{payload_off:x}, 长度 {payload_len} "
          f"({payload_len/2**30:.2f} GiB)")

    head = z.read(payload_off, 6 << 20)
    data_start, parts = parse_manifest(head)
    print(f"[*] manifest 解析成功：{len(parts)} 个分区；数据区起点(payload 内) 0x{data_start:x}")

    if args.list:
        print(f"\n{'partition':<18}{'ops':>6}{'data(MB)':>11}  类型")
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
            print(f"[-] 分区不存在: {name}")
            rc = 1
            continue
        print(f"\n[*] 提取 {name}（目标大小 {p.size} 字节, {p.size/1048576:.1f} MB）")
        img = build_image(z, payload_off, data_start, p)
        if p.hash:
            got = hashlib.sha256(img).digest()
            ok = got == p.hash
            print(f"    [{'OK' if ok else '!!'}] 整区 sha256 "
                  f"{'匹配' if ok else '不匹配'} ({got.hex()[:16]}…)")
            if not ok:
                rc = 1
        dst = outdir / f"{name}.img"
        dst.write_bytes(img)
        print(f"    [+] 写出 {dst} ({dst.stat().st_size} 字节)")

    print(f"\n[*] 累计网络读取 {z.bytes_read/1048576:.2f} MB")
    return rc


if __name__ == "__main__":
    sys.exit(main())
