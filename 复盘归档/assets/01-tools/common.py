#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
common.py — GhostLock（CVE-2026-43499）共用工具

提供：
  * 项目路径常量
  * adb 封装（含 su -c 提权执行、二进制拉取）
  * 统一的打印 / 分段工具

依赖：仅标准库（脚本需在 conda 环境 `ghostlock` 下运行，但本身零第三方依赖）。
"""
from __future__ import annotations

import shlex
import shutil
import subprocess
import sys
from pathlib import Path

# ---------------------------------------------------------------- 路径常量
ROOT = Path(__file__).resolve().parent
ARTIFACTS = ROOT / "03-artifacts"
RECON = ARTIFACTS / "recon"
REPORTS = ROOT / "04-reports"

for _d in (ARTIFACTS, RECON, REPORTS):
    _d.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------- 打印工具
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


# ---------------------------------------------------------------- adb 封装
def adb_path() -> str:
    exe = shutil.which("adb")
    if not exe:
        raise SystemExit(
            "未找到 adb。请把 platform-tools 加入 PATH，"
            "例如: D:\\ProgramsFile\\Part04_Development\\AboutAndroid\\Uotan\\Bin\\platform-tools"
        )
    return exe


def _run(args: list[str], binary: bool, timeout: int, check: bool) -> bytes | str:
    proc = subprocess.run(args, capture_output=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"命令失败 (rc={proc.returncode}): {' '.join(args)}\n"
            f"{proc.stderr.decode('utf-8', errors='replace')}"
        )
    return proc.stdout if binary else proc.stdout.decode("utf-8", errors="replace")


def adb(*args: str, serial: str | None = None, binary: bool = False,
        timeout: int = 180, check: bool = True) -> bytes | str:
    """执行 adb 子命令，自动附加 -s <serial>。"""
    cmd = [adb_path()]
    if serial:
        cmd += ["-s", serial]
    cmd += list(args)
    return _run(cmd, binary=binary, timeout=timeout, check=check)


def sh(device_cmd: str, serial: str | None = None, root: bool = True,
       binary: bool = False, timeout: int = 180, check: bool = True) -> bytes | str:
    """在设备上执行 shell 命令。

    root=True 时包成 `su -c '<cmd>'`（toybox/magisk su 均支持）。
    注意：整条设备命令作为**单个参数**交给 `adb shell`，避免参数被拆散。
    """
    full = f"su -c {shlex.quote(device_cmd)}" if root else device_cmd
    return adb("shell", full, serial=serial, binary=binary,
               timeout=timeout, check=check)


def exec_out(device_cmd: str, serial: str | None = None, root: bool = False,
             timeout: int = 180, check: bool = True) -> bytes:
    """二进制安全读取：走 `adb exec-out`（不分配 pty，不会被 CRLF 污染）。

    读 /proc/config.gz、/sys/kernel/btf/vmlinux 这类二进制必须用这个，
    否则 `adb shell cat` 的 pty 会做 LF->CRLF 转换导致 gzip/ELF 解析失败。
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
        raise SystemExit("没有处于 device 状态的 adb 设备，请先连接并授权。")
    if len(devices) > 1:
        raise SystemExit(f"检测到多台设备 {devices}，请用 --serial 指定。")
    return devices[0]


def is_root(serial: str | None = None) -> bool:
    """通过 id 判断 su 是否可用。"""
    try:
        out = sh("id", serial=serial, root=True, check=False)
        return "uid=0" in str(out)
    except Exception:
        return False
