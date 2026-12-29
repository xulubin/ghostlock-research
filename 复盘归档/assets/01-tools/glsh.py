#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
glsh.py — 与设备上常驻的 root shell 交互（方案 A′ 的客户端）

为什么需要它：
    直接手敲 `adb shell "..."` 有两大坑：
      1. cmd.exe 不把单引号当引号 → 整串被原样传给设备 shell；
      2. 命令里带引号/重定向/管道时，两层 shell 的转义极易出错。
    本脚本用 subprocess 的**参数列表**调用 adb（PC 侧完全不经过 shell），
    并把命令**先写成设备端文件再 cat 进 FIFO** →
    命令内容与引号彻底解耦，任何字符（引号、$、|、>、换行）都安全。

用法：
    python glsh.py --check                   # 检查 root shell 是否在线
    python glsh.py --dump                    # 打印全部累积输出
    python glsh.py "id"                      # 执行一条命令并打印新增输出
    python glsh.py "ls -l /data/misc" "cat /proc/cmdline"   # 顺序执行多条
    python glsh.py                           # 进入交互式 REPL（root# 提示符）
    python glsh.py --revert                  # 一键还原 rootless（无需重启）
    python glsh.py --clean                   # 还原 + 删除所有落盘痕迹
"""
from __future__ import annotations

import argparse
import pathlib
import subprocess
import sys
import tempfile
import time
import uuid

D = "/data/local/tmp/.glroot"
IN = f"{D}/in"
OUT = f"{D}/out"
REMOTE_CMD = f"{D}/cmd.txt"

ROOT_SLOT_MARK = "resident root shell online"


# ------------------------------------------------------------------ adb 封装
def adb(args: list[str], binary: bool = False):
    """参数列表调用 adb —— PC 侧不经过任何 shell，彻底避开引号问题。"""
    r = subprocess.run(["adb"] + args, capture_output=True)
    return r.stdout if binary else r.stdout.decode("utf-8", "replace")


def read_out() -> bytes:
    return adb(["exec-out", "cat", OUT], binary=True)


def push_text(text: str) -> None:
    """把命令文本写成设备端文件（内容任意，不经任何 shell 解析）。"""
    # 去掉 BOM（PowerShell 管道/部分编辑器会带上，会让首行命令名多出 \ufeff 而找不到）
    text = text.replace("\ufeff", "")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if not text.endswith("\n"):
        text += "\n"
    tmp = pathlib.Path(tempfile.gettempdir()) / "glsh_cmd.txt"
    tmp.write_bytes(text.encode("utf-8"))
    adb(["push", str(tmp), REMOTE_CMD])


def trigger() -> None:
    """固定命令触发：把命令文件内容灌进 FIFO。无用户内容参与，故无引号风险。"""
    adb(["shell", f"timeout 2 sh -c 'cat {REMOTE_CMD} > {IN}'"])


# ------------------------------------------------------------------ 执行
def run(cmd: str, timeout: float = 60.0, show: bool = True) -> str:
    """执行一条 root 命令，返回新增输出。用唯一 marker 判定结束（确定性）。"""
    marker = f"###GL_DONE_{uuid.uuid4().hex[:10]}###"
    before = len(read_out())
    push_text(f"{cmd}\necho \"{marker}\"\n")
    trigger()

    deadline = time.time() + timeout
    text = ""
    while time.time() < deadline:
        time.sleep(0.3)
        text = read_out()[before:].decode("utf-8", "replace")
        if marker in text:
            text = text.split(marker)[0]
            break
    if show and text:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
        sys.stdout.flush()
    return text


def check() -> bool:
    """主动探测（不依赖任何历史标记）：执行 `id`，看是否拿到 uid=0。"""
    out = run("id", timeout=15, show=False).strip()
    if "uid=0" in out:
        print(f"[*] root shell 在线：{out}")
        return True
    print("[!] root shell 未响应（或未提权）")
    print("    排查：.glroot/in 与 .glroot/out 是否存在；ksud 是否已由漏洞触发执行。")
    if out:
        print(f"    收到输出：{out[:200]}")
    return False


CLEAN_PATHS = (
    "/data/local/tmp/.glroot",
    "/data/local/tmp/ghostlock",
    "/data/local/tmp/ksud",
    "/data/local/tmp/glcmd.sh",
    "/data/local/tmp/houji-tcp.bin",
    "/data/local/tmp/houji-select.bin",
    "/data/local/tmp/corrupt.bin",
    "/data/local/tmp/.gl_proof.txt",
    "/data/local/tmp/.gl_proof.iomem",
    "/data/local/tmp/.gl_proof.kallsyms",
    "/data/local/tmp/.glrun.log",
    "/data/local/tmp/.ghostlock_root.sh",
    "/data/local/tmp/.ghostlock_iomem",
    "/data/local/tmp/.ghostlock_ksu.log",
)


def main() -> int:
    ap = argparse.ArgumentParser(description="与常驻 root shell 交互 / 一键还原")
    ap.add_argument("commands", nargs="*", help="要执行的命令（可多条）")
    ap.add_argument("--check", action="store_true", help="检查 root shell 是否在线")
    ap.add_argument("--dump", action="store_true", help="打印全部累积输出")
    ap.add_argument("--revert", action="store_true",
                    help="硬还原：恢复 SELinux Enforcing + 终止 root shell（会重新武装危险的 W1）")
    ap.add_argument("--soft-revert", action="store_true",
                    help="软还原：只终止 root shell，保留 Permissive（推荐；下次触发可跳过 W1）")
    ap.add_argument("--clean", action="store_true", help="软还原 + 删除所有落盘痕迹")
    ap.add_argument("--timeout", type=float, default=60.0)
    args = ap.parse_args()

    if args.check:
        return 0 if check() else 1

    if args.dump:
        sys.stdout.write(read_out().decode("utf-8", "replace"))
        return 0

    if args.revert or args.soft_revert or args.clean:
        if args.revert:
            print("[*] 硬还原：恢复 SELinux Enforcing + 清驻留进程 + 终止 root shell")
            print("    ⚠ 恢复 Enforcing 会『重新武装』W1 —— 下次触发又要面对那个会 panic 的阶段")
            run(f"sh {D}/revert.sh", timeout=25)
        else:
            print("[*] 软还原：只终止常驻 root shell（撤销 W2 的 cred 提权）")
            print("    保留 SELinux Permissive —— 下次触发将直接跳过 W1")
            print("    （W1『SELinux→permissive』是本机唯一会 panic 的阶段，跳过它显著更安全）")
            # 必须用 $$（shell 自身 PID）而不是 $PPID：
            # kill 是 shell 内建，在本进程内执行，此时 $PPID 指的是 shell 的**父进程**
            # —— 而常驻 root shell 早已孤儿化，父进程是 init(1)，kill -9 1 无效。
            # revert.sh 里用 $PPID 是对的（它是独立子进程，$PPID 才等于 root shell）。
            run("kill -9 $$", timeout=6, show=False)
        time.sleep(1.5)
        enf = adb(["shell", "cat /sys/fs/selinux/enforce"]).strip()
        print(f"[*] 当前 enforcing = {enf}"
              + ("   = Permissive（下次触发跳过 W1）" if enf == "0" else "   = Enforcing（下次触发需过 W1）"))
        if args.clean:
            print("[*] 删除落盘痕迹 …")
            adb(["shell", "rm -rf " + " ".join(CLEAN_PATHS)])
            print(adb(["shell", "ls -l /data/local/tmp"]))
        return 0

    # 单独的 `-` 表示“改从 stdin 读命令”，故先过滤掉它
    cmds = [c for c in args.commands if c != "-"]
    if cmds:
        for c in cmds:
            run(c, timeout=args.timeout)
        return 0

    # 从管道读取命令（每行一条）—— 彻底避开宿主 shell 的引号问题：
    #     echo "ls -l /data/misc" | python glsh.py -
    if not sys.stdin.isatty():
        lines = [ln.rstrip("\n") for ln in sys.stdin if ln.strip()]
        for ln in lines:
            print(f"\n$ {ln}")
            run(ln, timeout=args.timeout)
        return 0

    # 交互式 REPL
    if not check():
        return 1
    print("[*] 进入交互模式：输入命令后回车执行；exit / quit 退出\n")
    while True:
        try:
            line = input("root# ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        if line in ("exit", "quit", ":q"):
            break
        run(line, timeout=args.timeout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
