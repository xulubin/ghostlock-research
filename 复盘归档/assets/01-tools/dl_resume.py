#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
dl_resume.py — 可续传的多镜像下载器

为什么自己写：
  GitHub release 直链会 302 到 release-assets.githubusercontent.com，在国内常超时。
  本脚本按顺序试多个镜像，并支持 HTTP Range 断点续传 —— 某次调用中断后重跑即可继续。

用法：
  python dl_resume.py --out <path> [--sha256 <hex>] <url1> [url2 ...]
"""
from __future__ import annotations

import argparse
import hashlib
import os
import sys
import time
from pathlib import Path

import requests

UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)"}

MIRRORS = [
    "https://ghfast.top/",
    "https://gh-proxy.com/",
    "https://ghp.ci/",
    "https://github.moeyy.xyz/",
    "https://gh.llkk.cc/",
    "",
]


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def try_fetch(url: str, out: Path, total_hint: int) -> bool:
    """尽力把一个 URL 下完（支持续传）。返回是否「本次尝试未报错地推进」。"""
    have = out.stat().st_size if out.exists() else 0
    headers = dict(UA)
    if have:
        headers["Range"] = f"bytes={have}-"
    try:
        r = requests.get(url, headers=headers, stream=True, timeout=(20, 60),
                         allow_redirects=True)
    except Exception as e:  # noqa: BLE001
        print(f"    [{url[:60]}] 连接失败: {str(e)[:80]}")
        return False

    if r.status_code == 416:                      # 已经下完
        return True
    if have and r.status_code == 200:             # 服务端不支持续传 → 重来
        print("    服务端不支持续传，从头开始")
        have = 0
    elif r.status_code not in (200, 206):
        print(f"    http {r.status_code}")
        return False

    total = int(r.headers.get("Content-Length", 0)) + (have if r.status_code == 206 else 0)
    if not total:
        total = total_hint
    mode = "ab" if have else "wb"
    done = have
    t0 = time.time()
    last = 0.0
    try:
        with out.open(mode) as f:
            for chunk in r.iter_content(1 << 20):
                if not chunk:
                    continue
                f.write(chunk)
                done += len(chunk)
                now = time.time()
                if now - last > 3:
                    last = now
                    sp = done / max(now - t0, 1e-6) / 1048576
                    pct = (done * 100.0 / total) if total else 0
                    print(f"    {done/1048576:8.1f} / {total/1048576:8.1f} MiB  "
                          f"({pct:5.1f}%)  {sp:5.2f} MiB/s", flush=True)
    except Exception as e:  # noqa: BLE001
        print(f"    传输中断: {str(e)[:80]}  （已保存 {done/1048576:.1f} MiB，可续传）")
        return True
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--sha256", default="")
    ap.add_argument("--rounds", type=int, default=6)
    ap.add_argument("urls", nargs="+")
    args = ap.parse_args()

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)

    if args.sha256 and out.exists() and sha256_of(out) == args.sha256.lower():
        print(f"[+] 已存在且校验通过: {out}")
        return 0

    # 记录一次 HEAD 拿到总大小（尽力）
    hint = 0
    for u in args.urls:
        try:
            h = requests.head(u, headers=UA, timeout=15, allow_redirects=True)
            if h.status_code == 200 and h.headers.get("Content-Length"):
                hint = int(h.headers["Content-Length"])
                print(f"[*] 总大小 = {hint} 字节 ({hint/1048576:.1f} MiB)")
                break
        except Exception:  # noqa: BLE001
            pass

    urls = []
    for base in MIRRORS:
        for u in args.urls:
            urls.append(base + u if base and u.startswith("http") else u)

    for rnd in range(1, args.rounds + 1):
        for u in urls:
            if hint and out.exists() and out.stat().st_size >= hint:
                break
            print(f"[轮 {rnd}] {u[:90]}")
            try_fetch(u, out, hint)
            if hint and out.exists() and out.stat().st_size >= hint:
                break
        if hint and out.exists() and out.stat().st_size >= hint:
            break

    if not out.exists():
        print("[-] 完全失败")
        return 1
    size = out.stat().st_size
    print(f"\n[*] 最终大小 = {size} 字节 ({size/1048576:.1f} MiB)")
    if hint and size != hint:
        print(f"[-] 大小不符（期望 {hint}）→ 未下完，请重跑本命令续传")
        return 2
    if args.sha256:
        got = sha256_of(out)
        ok = got == args.sha256.lower()
        print(f"    sha256 = {got}")
        print(f"[{'OK' if ok else '!!'}] 校验{'通过' if ok else '失败'}")
        return 0 if ok else 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
