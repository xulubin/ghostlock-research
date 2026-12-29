#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
common.py — shared utilities for GhostLock (CVE-2026-43499)

Provides:
  * project path constants
  * adb wrapper (including su -c privileged execution and binary pulls)
  * consistent printing / section helpers

Dependencies: standard library only (the scripts should be run in the conda
environment `ghostlock`, but the scripts themselves have zero third-party deps).
"""
from __future__ import annotations

import shlex
import shutil
import subprocess
import sys
from pathlib import Path

# ---------------------------------------------------------------- path constants
ROOT = Path(__file__).resolve().parent
ARTIFACTS = ROOT / "03-artifacts"
RECON = ARTIFACTS / "recon"
REPORTS = ROOT / "04-reports"

for _d in (ARTIFACTS, RECON, REPORTS):
    _d.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------- printing helpers
def hr(title: str = "") -> None:
    if title:
        print(f"\n{'=' * 8} {title} {'=' * 8}")
    else:
        print("-" * 60)


def info(msg: str) -> None:
    print(f"[*] {msg}")


def ok(msg: str) -> None:
    print(f"[+] {msg}")


def warn(msg: str) -> None:
    print(f"[!] {msg}")


def err(msg: str) -> None:
    print(f"[-] {msg}", file=sys.stderr)


# ---------------------------------------------------------------- adb wrapper
def adb_path() -> str:
    exe = shutil.which("adb")
    if not exe:
        raise SystemExit(
            "adb not found. Add platform-tools to PATH, "
            "for example: D:\\ProgramsFile\\Part04_Development\\AboutAndroid\\Uotan\\Bin\\platform-tools"
        )
    return exe


def _run(args: list[str], binary: bool, timeout: int, check: bool) -> bytes | str:
    proc = subprocess.run(args, capture_output=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed (rc={proc.returncode}): {' '.join(args)}\n"
            f"{proc.stderr.decode('utf-8', errors='replace')}"
        )
    return proc.stdout if binary else proc.stdout.decode("utf-8", errors="replace")


def adb(*args: str, serial: str | None = None, binary: bool = False,
        timeout: int = 180, check: bool = True) -> bytes | str:
    """Run an adb subcommand, automatically appending -s <serial>."""
    cmd = [adb_path()]
    if serial:
        cmd += ["-s", serial]
    cmd += list(args)
    return _run(cmd, binary=binary, timeout=timeout, check=check)


def sh(device_cmd: str, serial: str | None = None, root: bool = True,
       binary: bool = False, timeout: int = 180, check: bool = True) -> bytes | str:
    """Run a shell command on the device.

    With root=True the command is wrapped as `su -c '<cmd>'` (supported by both toybox and magisk su).
    Note: the whole device command is passed to `adb shell` as a **single argument** so it is not split up.
    """
    full = f"su -c {shlex.quote(device_cmd)}" if root else device_cmd
    return adb("shell", full, serial=serial, binary=binary,
               timeout=timeout, check=check)


def exec_out(device_cmd: str, serial: str | None = None, root: bool = False,
             timeout: int = 180, check: bool = True) -> bytes:
    """Binary-safe read: goes through `adb exec-out` (no pty allocated, so no CRLF contamination).

    Reading binaries such as /proc/config.gz and /sys/kernel/btf/vmlinux must use this,
    otherwise the pty of `adb shell cat` performs LF->CRLF translation and breaks gzip/ELF parsing.
    """
    full = f"su -c {shlex.quote(device_cmd)}" if root else device_cmd
    return adb("exec-out", full, serial=serial, binary=True,
               timeout=timeout, check=check)


def list_devices() -> list[str]:
    out = adb("devices")
    serials = []
    for line in out.splitlines()[1:]:
        line = line.strip()
        if line and "\t" in line:
            serial, state = line.split("\t", 1)
            if state.strip() == "device":
                serials.append(serial)
    return serials


def pick_device(serial: str | None = None) -> str:
    if serial:
        return serial
    devices = list_devices()
    if not devices:
        raise SystemExit("no adb device in 'device' state; connect and authorize one first.")
    if len(devices) > 1:
        raise SystemExit(f"multiple devices detected {devices}; use --serial to select one.")
    return devices[0]


def is_root(serial: str | None = None) -> bool:
    """Check via id whether su is available."""
    try:
        out = sh("id", serial=serial, root=True, check=False)
        return "uid=0" in str(out)
    except Exception:
        return False
