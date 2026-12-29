#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
dl_resume.py — resumable multi-mirror downloader

Why write our own:
  Direct GitHub release links 302 to release-assets.githubusercontent.com, which often
  times out in mainland China. This script tries several mirrors in order and supports
  HTTP Range resumption — after an interrupted call, just rerun to continue.

Usage:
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
    """Best-effort download of one URL (with resumption). Returns whether "this attempt made progress without error"."""
    have = out.stat().st_size if out.exists() else 0
    headers = dict(UA)
    if have:
        headers["Range"] = f"bytes={have}-"
    try:
        r = requests.get(url, headers=headers, stream=True, timeout=(20, 60),
                         allow_redirects=True)
    except Exception as e:  # noqa: BLE001
        print(f"    [{url[:60]}] connection failed: {str(e)[:80]}")
        return False

    if r.status_code == 416:                      # already fully downloaded
        return True
    if have and r.status_code == 200:             # server does not support resume -> start over
        print("    server does not support resume, starting from scratch")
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
        print(f"    transfer interrupted: {str(e)[:80]}  (saved {done/1048576:.1f} MiB, resumable)")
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
        print(f"[+] already present and verified: {out}")
        return 0

    # One HEAD request to get the total size (best effort)
    hint = 0
    for u in args.urls:
        try:
            h = requests.head(u, headers=UA, timeout=15, allow_redirects=True)
            if h.status_code == 200 and h.headers.get("Content-Length"):
                hint = int(h.headers["Content-Length"])
                print(f"[*] total size = {hint} bytes ({hint/1048576:.1f} MiB)")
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
            print(f"[round {rnd}] {u[:90]}")
            try_fetch(u, out, hint)
            if hint and out.exists() and out.stat().st_size >= hint:
                break
        if hint and out.exists() and out.stat().st_size >= hint:
            break

    if not out.exists():
        print("[-] failed completely")
        return 1
    size = out.stat().st_size
    print(f"\n[*] final size = {size} bytes ({size/1048576:.1f} MiB)")
    if hint and size != hint:
        print(f"[-] size mismatch (expected {hint}) -> incomplete, rerun this command to resume")
        return 2
    if args.sha256:
        got = sha256_of(out)
        ok = got == args.sha256.lower()
        print(f"    sha256 = {got}")
        print(f"[{'OK' if ok else '!!'}] verification {'passed' if ok else 'failed'}")
        return 0 if ok else 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
