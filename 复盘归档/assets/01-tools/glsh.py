#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
glsh.py — talk to the resident root shell on the device (client for scheme A')

Why this is needed:
    Typing `adb shell "..."` by hand has two big pitfalls:
      1. cmd.exe does not treat single quotes as quotes -> the whole string is passed to the device shell verbatim;
      2. when the command contains quotes/redirections/pipes, escaping across two shell layers goes wrong very easily.
    This script calls adb with a subprocess **argument list** (no shell at all on the PC side),
    and **first writes the command to a device-side file, then cats it into the FIFO** ->
    the command content is completely decoupled from quoting, so any characters (quotes, $, |, >, newlines) are safe.

Usage:
    python glsh.py --check                   # check whether the root shell is online
    python glsh.py --dump                    # print all accumulated output
    python glsh.py "id"                      # run one command and print the new output
    python glsh.py "ls -l /data/misc" "cat /proc/cmdline"   # run several commands in order
    python glsh.py                           # enter the interactive REPL (root# prompt)
    python glsh.py --revert                  # one-shot revert to rootless (no reboot needed)
    python glsh.py --clean                   # revert + delete all on-disk traces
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


# ------------------------------------------------------------------ adb wrapper
def adb(args: list[str], binary: bool = False):
    """Call adb with an argument list -- no shell at all on the PC side, completely avoiding quoting issues."""
    r = subprocess.run(["adb"] + args, capture_output=True)
    return r.stdout if binary else r.stdout.decode("utf-8", "replace")


def read_out() -> bytes:
    return adb(["exec-out", "cat", OUT], binary=True)


def push_text(text: str) -> None:
    """Write the command text to a device-side file (arbitrary content, never parsed by any shell)."""
    # Strip the BOM (PowerShell pipes / some editors add one, which would put a \ufeff in front of the first
    # line's command name and make it unfindable)
    text = text.replace("\ufeff", "")
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    if not text.endswith("\n"):
        text += "\n"
    tmp = pathlib.Path(tempfile.gettempdir()) / "glsh_cmd.txt"
    tmp.write_bytes(text.encode("utf-8"))
    adb(["push", str(tmp), REMOTE_CMD])


def trigger() -> None:
    """Fixed command trigger: feeds the command file content into the FIFO. No user content is involved, so no quoting risk."""
    adb(["shell", f"timeout 2 sh -c 'cat {REMOTE_CMD} > {IN}'"])


# ------------------------------------------------------------------ execution
def run(cmd: str, timeout: float = 60.0, show: bool = True) -> str:
    """Run one root command and return the new output. A unique marker decides completion (deterministic)."""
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
    """Active probe (does not rely on any historical marker): run `id` and see whether uid=0 comes back."""
    out = run("id", timeout=15, show=False).strip()
    if "uid=0" in out:
        print(f"[*] root shell online: {out}")
        return True
    print("[!] root shell not responding (or not elevated)")
    print("    Troubleshoot: do .glroot/in and .glroot/out exist; has ksud already been executed by the exploit.")
    if out:
        print(f"    received output: {out[:200]}")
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
    ap = argparse.ArgumentParser(description="Talk to the resident root shell / one-shot revert")
    ap.add_argument("commands", nargs="*", help="commands to run (multiple allowed)")
    ap.add_argument("--check", action="store_true", help="check whether the root shell is online")
    ap.add_argument("--dump", action="store_true", help="print all accumulated output")
    ap.add_argument("--revert", action="store_true",
                    help="hard revert: restore SELinux Enforcing + terminate the root shell (re-arms the dangerous W1)")
    ap.add_argument("--soft-revert", action="store_true",
                    help="soft revert: only terminate the root shell, keep Permissive (recommended; the next trigger can skip W1)")
    ap.add_argument("--clean", action="store_true", help="soft revert + delete all on-disk traces")
    ap.add_argument("--timeout", type=float, default=60.0)
    args = ap.parse_args()

    if args.check:
        return 0 if check() else 1

    if args.dump:
        sys.stdout.write(read_out().decode("utf-8", "replace"))
        return 0

    if args.revert or args.soft_revert or args.clean:
        if args.revert:
            print("[*] hard revert: restore SELinux Enforcing + clear resident processes + terminate the root shell")
            print("    WARNING: restoring Enforcing 're-arms' W1 -- the next trigger faces that panic-capable stage again")
            run(f"sh {D}/revert.sh", timeout=25)
        else:
            print("[*] soft revert: only terminate the resident root shell (undoes W2's cred privilege escalation)")
            print("    SELinux Permissive is kept -- the next trigger will skip W1 directly")
            print("    (W1 'SELinux->permissive' is the only panic-capable stage on this machine; skipping it is markedly safer)")
            # Must use $$ (the shell's own PID), not $PPID:
            # kill is a shell builtin executed in this very process, so here $PPID refers to the shell's **parent**
            # -- and the resident root shell was orphaned long ago, so its parent is init(1) and kill -9 1 is useless.
            # In revert.sh, $PPID is correct (it is a separate child process, so $PPID equals the root shell).
            run("kill -9 $$", timeout=6, show=False)
        time.sleep(1.5)
        enf = adb(["shell", "cat /sys/fs/selinux/enforce"]).strip()
        print(f"[*] current enforcing = {enf}"
              + ("   = Permissive (next trigger skips W1)" if enf == "0" else "   = Enforcing (next trigger must go through W1)"))
        if args.clean:
            print("[*] deleting on-disk traces ...")
            adb(["shell", "rm -rf " + " ".join(CLEAN_PATHS)])
            print(adb(["shell", "ls -l /data/local/tmp"]))
        return 0

    # A lone `-` means "read commands from stdin instead", so filter it out first
    cmds = [c for c in args.commands if c != "-"]
    if cmds:
        for c in cmds:
            run(c, timeout=args.timeout)
        return 0

    # Read commands from a pipe (one per line) -- completely avoids the host shell's quoting issues:
    #     echo "ls -l /data/misc" | python glsh.py -
    if not sys.stdin.isatty():
        lines = [ln.rstrip("\n") for ln in sys.stdin if ln.strip()]
        for ln in lines:
            print(f"\n$ {ln}")
            run(ln, timeout=args.timeout)
        return 0

    # Interactive REPL
    if not check():
        return 1
    print("[*] entering interactive mode: type a command and press Enter to run; exit / quit to leave\n")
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
