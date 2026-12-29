#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
glk1_make.py — 把 GhostLock 的 HOCON profile 组装成 native CLI 需要的 GLK1(v2) 二进制

为什么需要它：
  `ghostlock` 可执行文件**只接受 GLK1 二进制**（`--load-prebuilt-profile <bin>` 或
  `--ghostlock-app-call` 走 stdin），不接受 HOCON。官方通过 Gradle 的
  `./gradlew exportKernelProfiles` 生成；本脚本用纯 Python 复刻同样结果，
  **不需要 JDK / Gradle / Android SDK**。

线格式（权威定义 `src/core/profile/binary.h` + `profile-core/.../NativeProfile.kt`）：
    u32 magic(0x0D000721) u16 version(2) u16 frontend u16 backend u16 middleware
    u16 release_len u16 reserved(0)  release(utf-8)
    u16 section_count
    per section:  u8 name_len  name  u32 entry_count
                  per entry: u8 key_len  key  u64 value
  小端；value 是原始位容器（有符号用二补码）；**presence 由 key 是否出现决定**。

两条容易踩的规则（已在 Kotlin 侧逐行确认）：
  1. **PLAIN 字段永远写出**（值为 null 时写 0）；只有 **OPT 字段**（`kernel` 段、
     `route.select_stack` / `route.multicast_waiter` 的可选项）在缺省时**省略**。
     所以 profile 里的 `kernel_phys_load = null` ⇒ 该条目不写出 ⇒ native 回退编译期默认。
  2. **只写出当前路由那一个 `route.*` 段**。

用法：
    python glk1_make.py --dump <bin>                      # 解码并打印（用于与官方产物对账）
    python glk1_make.py --out houji.bin                   # 按内置规则生成
    python glk1_make.py --route select_stack --out alt.bin
"""
from __future__ import annotations

import argparse
import pathlib
import struct
import sys

MAGIC = 0x0D000721
VERSION = 2
FRONTEND_ROOT_CHILD = 1
BACKEND_CVE_2026_43499 = 1
ROUTE_WIRE = {"tcp_zerocopy": 1, "select_stack": 2, "multicast_waiter": 3}
ROUTE_TOKEN = {v: k for k, v in ROUTE_WIRE.items()}

# ---- 段定义：(名字, [(键, 是否 OPT)])，顺序与 Kotlin NativeProfileDocument.sections() 一致
SEC_META = ("meta", [("kernel_major", 0), ("recommend_shizuku", 0),
                     ("fallback_route", 0), ("safe_mode", 0)])
SEC_TASK = ("task_struct", [(k, 0) for k in (
    "prio", "normal_prio", "sched_task_group", "pi_lock", "pi_waiters",
    "pi_top_task", "pi_blocked_on", "pid", "tgid", "atomic_flags",
    "real_cred", "cred", "comm", "tasks", "seccomp")])
SEC_CRED = ("cred", [(k, 0) for k in (
    "copy_size", "usage_offset", "usage_value", "caps_offset", "caps_count",
    "caps_value", "ref_count", "ref0_offset", "ref1_offset", "ref2_offset",
    "ref3_offset", "ref0_image", "ref1_image", "ref2_image", "ref3_image")])
SEC_OFFSET = ("offset", [(k, 0) for k in (
    "init_task", "init_cred", "empty_zero_page", "root_task_group",
    "selinux_enforcing", "selinux_blob_sizes", "security_hook_heads",
    "slide_nfulnl_logger", "slide_loggers_0_1", "slide_boot_id")])
SEC_KERNEL = ("kernel", [("kernel_phys_load", 1), ("kernel_phys_offset", 1),
                         ("compact_waiter", 1), ("kernelsnitch_collisions", 1),
                         ("mm_struct_sz", 1)])
SEC_CPUS = ("execution.recommended_cpus", [("main", 0), ("consumer", 0)])
SEC_HEAP = ("execution.heap", [(k, 0) for k in (
    "prepare_max_attempts", "prepare_timeout_ms", "kernelsnitch_timeout_ms")])
SEC_RACE = ("execution.race", [(k, 0) for k in (
    "route_wait_ms", "route_done_timeout_ms", "setup_settle_us", "state_poll_interval_us")])
SEC_STAGES = ("execution.stages", [(k, 0) for k in (
    "w1_attempts", "w1_settle_us", "w1_scratch_repair_attempts",
    "w2_attempts", "w2_settle_us", "w3_chain_rounds", "w3_attempts", "w3_settle_us")])
SEC_HANDOFF = ("execution.handoff", [(k, 0) for k in (
    "pre_dispatch_settle_ms", "module_poll_attempts", "module_poll_interval_ms",
    "enforce_poll_attempts", "enforce_poll_interval_ms")])
SEC_CONSUMER = ("execution.consumer", [("max_calls", 0), ("burst_calls", 0)])

ROUTE_SECTIONS = {
    1: ("route.tcp_zerocopy", [("attempts", 0), ("arm_sequence", 0),
                               ("post_receive_hold_iterations", 0)]),
    2: ("route.select_stack", [("waiter_shift", 1), ("compact_waiter", 1),
                               ("enter_delay_us", 1), ("timeout_us", 1)]),
    3: ("route.multicast_waiter", [("waiter_off", 1), ("buffer_size", 1),
                                   ("task_offset", 1), ("lock_offset", 1)]),
}


# ------------------------------------------------------------------ HOCON 解析
def _tokenize(text: str):
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in " \t\r\n":
            i += 1
            continue
        if c == "#" or (c == "/" and i + 1 < n and text[i + 1] == "/"):
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if c in "{}[]=:,":
            yield ("punct", c)          # 必须与其他分支一致地 yield 二元组
            i += 1
            continue
        if c == '"':
            j = i + 1
            buf = []
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j + 1])
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            yield ("str", "".join(buf))
            i = j + 1
            continue
        j = i
        while j < n and text[j] not in " \t\r\n{}[]=:,\"#":
            j += 1
        tok = text[i:j]
        if tok:
            yield ("word", tok)
        i = j


def _parse_value(toks, pos):
    kind, val = toks[pos]
    if kind == "str":
        return val, pos + 1
    low = val.lower()
    if low == "null":
        return None, pos + 1
    if low in ("true", "false"):
        return low == "true", pos + 1
    try:
        return int(val, 10), pos + 1
    except ValueError:
        try:
            return float(val), pos + 1
        except ValueError:
            return val, pos + 1


def _parse_object(toks, pos):
    """解析 `{ ... }`（pos 指向 '{' 之后的第一个 token）。"""
    obj = {}
    while pos < len(toks):
        kind, val = toks[pos]
        if kind == "punct" and val == "}":
            return obj, pos + 1
        if kind == "word" and val == "include":
            # include "file" —— 由 load_hocon 负责展开
            pos += 1
            if pos < len(toks) and toks[pos][0] == "str":
                obj.setdefault("__include__", []).append(toks[pos][1])
                pos += 1
            continue
        if kind != "word":
            pos += 1
            continue
        key = val
        pos += 1
        if pos >= len(toks):
            break
        k2, v2 = toks[pos]
        if k2 == "punct" and v2 in ":=":
            pos += 1
            if pos < len(toks) and toks[pos] == ("punct", "{"):
                sub, pos = _parse_object(toks, pos + 1)
                obj[key] = sub
            else:
                value, pos = _parse_value(toks, pos)
                obj[key] = value
        elif k2 == "punct" and v2 == "{":
            sub, pos = _parse_object(toks, pos + 1)
            obj[key] = sub
        else:
            pos += 1
    return obj, pos


def load_hocon(path: pathlib.Path, stack: tuple = ()) -> dict:
    """解析一份 HOCON 并递归展开 include；本文件覆盖被 include 的文件。

    `stack` 只沿**当前路径**防环，不用全局集合 —— 否则同一文件被两条不同
    路径 include 时，第二条会拿到空 dict 而丢配置。
    """
    if not path.exists():
        return {}
    key = path.resolve()
    if key in stack:
        return {}
    toks = list(_tokenize(path.read_text(encoding="utf-8", errors="replace")))
    root, _ = _parse_object(toks, 0)
    merged: dict = {}
    for inc in root.pop("__include__", []):
        _deep_merge(merged, load_hocon(path.parent / inc, stack + (key,)))
    _deep_merge(merged, root)
    return merged


def _deep_merge(dst: dict, src: dict) -> None:
    for k, v in src.items():
        if isinstance(v, dict) and isinstance(dst.get(k), dict):
            _deep_merge(dst[k], v)
        else:
            dst[k] = v


def dig(d: dict, dotted: str):
    cur = d
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


# ------------------------------------------------------------------ GLK1 编码
def _to_u64(v):
    """原始位容器：有符号走二补码；None → 0。"""
    if v is None:
        return 0
    if isinstance(v, bool):
        return int(v)
    return int(v) & 0xFFFFFFFFFFFFFFFF


def build_document(flat: dict, route_token: str, release: str) -> bytes:
    """flat 是以 Kotlin `NativeProfileDocument.from(value)` 的口径组织的扁平映射。"""
    route = ROUTE_WIRE[route_token]
    rel = release.encode("utf-8")
    secs = [SEC_META, SEC_TASK, SEC_CRED, SEC_OFFSET, SEC_KERNEL,
            SEC_CPUS, SEC_HEAP, SEC_RACE, SEC_STAGES, SEC_HANDOFF, SEC_CONSUMER]
    secs.append(ROUTE_SECTIONS[route])

    out_sections = []
    for name, fields in secs:
        entries = []
        for key, opt in fields:
            v = flat.get(f"{name}.{key}")
            if v is None and not opt:
                v = 0                      # PLAIN：缺省写 0
            if v is None and opt:
                continue                   # OPT：缺省**省略**
            entries.append((key, _to_u64(v)))
        if entries:
            out_sections.append((name, entries))

    buf = bytearray()
    buf += struct.pack("<IHHHHHH", MAGIC, VERSION, FRONTEND_ROOT_CHILD,
                       BACKEND_CVE_2026_43499, route, len(rel), 0)
    buf += rel
    buf += struct.pack("<H", len(out_sections))
    for name, entries in out_sections:
        nb = name.encode("utf-8")
        buf += struct.pack("<B", len(nb)) + nb
        buf += struct.pack("<I", len(entries))
        for key, value in entries:
            kb = key.encode("utf-8")
            buf += struct.pack("<B", len(kb)) + kb
            buf += struct.pack("<Q", value)
    return bytes(buf)


def decode_document(blob: bytes) -> dict:
    """独立解码器，镜像 src/core/profile/binary.cpp::parse_v2 的边界检查。"""
    if len(blob) < 16:
        raise ValueError("too short")
    magic, ver, fe, be, mw, rl, _res = struct.unpack_from("<IHHHHHH", blob, 0)
    if magic != MAGIC:
        raise ValueError(f"bad magic 0x{magic:08x}")
    if ver != VERSION:
        raise ValueError(f"bad version {ver}")
    p = 16
    release = blob[p:p + rl].decode("utf-8", "replace")
    p += rl
    (nsec,) = struct.unpack_from("<H", blob, p)
    p += 2
    sections = {}
    for _ in range(nsec):
        (nl,) = struct.unpack_from("<B", blob, p)
        p += 1
        name = blob[p:p + nl].decode("utf-8")
        p += nl
        (cnt,) = struct.unpack_from("<I", blob, p)
        p += 4
        ents = {}
        for _ in range(cnt):
            (kl,) = struct.unpack_from("<B", blob, p)
            p += 1
            key = blob[p:p + kl].decode("utf-8")
            p += kl
            (val,) = struct.unpack_from("<Q", blob, p)
            p += 8
            ents[key] = val
        sections[name] = ents
    return {"release": release, "frontend": fe, "backend": be,
            "middleware": mw, "sections": sections, "consumed": p, "size": len(blob)}


def print_dump(blob: bytes) -> None:
    d = decode_document(blob)
    print(f"magic ok | version={VERSION} | frontend={d['frontend']} backend={d['backend']}")
    print(f"route(middleware)={d['middleware']} ({ROUTE_TOKEN.get(d['middleware'], '?')})")
    print(f"release = {d['release']}")
    print(f"payload = {d['consumed']} / {d['size']} 字节"
          f"{'  [尾部有剩余字节!]' if d['consumed'] != d['size'] else ''}")
    print(f"段数 = {len(d['sections'])}")
    for name, ents in d["sections"].items():
        print(f"\n  [{name}]  {len(ents)} 项")
        for k, v in ents.items():
            signed = v - (1 << 64) if v >= (1 << 63) else v
            extra = f"  (= {signed})" if signed != v else ""
            print(f"      {k:<32} {v:>20}{extra}")


# ------------------------------------------------------------------ 组装规则
ASSETS_DEFAULT = pathlib.Path(__file__).parent / "03-artifacts/apk-analysis/assets/kernel_profiles"
PROFILE_DEFAULT = "6.1.118-android14-11-gca0ef6d17716-ab13624819.conf"


def assemble(assets: pathlib.Path, profile_name: str, route_override: str | None) -> tuple[bytes, dict]:
    prof = load_hocon(assets / profile_name)
    release = prof.get("release")
    if not release:
        raise SystemExit("profile 缺少 release")

    # 路由：active + fallback
    route_block = prof.get("route") or {}
    fb_block = prof.get("fallback") or {}
    route_token = route_override
    if route_token is None:
        route_token = next((k for k in route_block if k in ROUTE_WIRE), None)
    if route_token not in ROUTE_WIRE:
        raise SystemExit(f"无法确定路由（route 块={list(route_block)}，--route={route_override}）")
    fb_to = fb_block.get("to")
    fb_token = fb_to if fb_to in ROUTE_WIRE else None

    # execution 公共调参 + 两个路由各自的路由级调参（profile 可能"回退到"另一路由）
    exec_root = {}
    _deep_merge(exec_root, load_hocon(assets / "execution-tuning.conf"))
    for tok in {route_token, fb_token} - {None}:
        _deep_merge(exec_root, load_hocon(assets / f"execution-{tok.replace('_', '-')}.conf"))
    execution = exec_root.get("execution", {})

    def first(*vals):
        """返回第一个非 None 的值 —— 不能用 `or`：0 是合法值。"""
        for v in vals:
            if v is not None:
                return v
        return None

    fb_route_block = fb_block.get("route") or {}

    def any_route_compact_waiter(blk: dict):
        """compact_waiter 描述的是**内核 waiter 布局**，是设备事实；
        profile 只是习惯性把它写在某个路由块里。所以按"任意路由块"取值，
        这样 `--route select_stack` 也能得到正确结果。"""
        for tok in ROUTE_WIRE:
            v = dig(blk, f"{tok}.compact_waiter")
            if v is not None:
                return v
        return None

    # Kotlin 从扁平键 `compact_waiter` 读（native 归入 kernel 段）
    cw = first(any_route_compact_waiter(route_block),
               any_route_compact_waiter(fb_route_block),
               dig(prof, "compact_waiter"))

    # select_stack 的 waiter_shift：Kotlin 从扁平键 `pselect_waiter_shift` 读
    ws = first(dig(prof, "pselect_waiter_shift"),
               dig(route_block, "select_stack.waiter_shift"),
               dig(fb_route_block, "select_stack.waiter_shift"))

    routes_exec = execution.get("routes", {})

    flat: dict = {
        "meta.kernel_major": prof.get("kernel_major"),
        "meta.recommend_shizuku": prof.get("recommend_shizuku"),
        "meta.fallback_route": ROUTE_WIRE.get(fb_token) if fb_token else 0,
        "meta.safe_mode": 0,
        # kernel 段（全是 OPT）
        "kernel.kernel_phys_load": prof.get("kernel_phys_load"),
        "kernel.kernel_phys_offset": prof.get("kernel_phys_offset"),
        "kernel.compact_waiter": cw,
        "kernel.kernelsnitch_collisions": dig(prof, "kernelsnitch.collisions"),
        "kernel.mm_struct_sz": dig(prof, "kernelsnitch.mm_struct_sz"),
        # execution
        "execution.recommended_cpus.main": dig(execution, "recommended_cpus.main"),
        "execution.recommended_cpus.consumer": dig(execution, "recommended_cpus.consumer"),
        "execution.heap.prepare_max_attempts": dig(execution, "heap.prepare_max_attempts"),
        "execution.heap.prepare_timeout_ms": dig(execution, "heap.prepare_timeout_ms"),
        "execution.heap.kernelsnitch_timeout_ms": dig(execution, "heap.kernelsnitch_timeout_ms"),
        "execution.race.route_wait_ms": dig(execution, "race.route_wait_ms"),
        "execution.race.route_done_timeout_ms": dig(execution, "race.route_done_timeout_ms"),
        "execution.race.setup_settle_us": dig(execution, "race.setup_settle_us"),
        "execution.race.state_poll_interval_us": dig(execution, "race.state_poll_interval_us"),
        "execution.consumer.max_calls": dig(routes_exec, "select_stack.consumer_max_calls"),
        "execution.consumer.burst_calls": dig(routes_exec, "select_stack.consumer_burst_calls"),
    }
    for k in ("w1_attempts", "w1_settle_us", "w1_scratch_repair_attempts",
              "w2_attempts", "w2_settle_us", "w3_chain_rounds", "w3_attempts",
              "w3_settle_us"):
        flat[f"execution.stages.{k}"] = dig(execution, f"stages.{k}")
    for k in ("pre_dispatch_settle_ms", "module_poll_attempts",
              "module_poll_interval_ms", "enforce_poll_attempts",
              "enforce_poll_interval_ms"):
        flat[f"execution.handoff.{k}"] = dig(execution, f"handoff.{k}")

    # task_struct / cred / offset（全部 PLAIN，缺省写 0）
    for k, _ in SEC_TASK[1]:
        flat[f"task_struct.{k}"] = dig(prof, f"task_struct.{k}")
    for k, _ in SEC_CRED[1]:
        flat[f"cred.{k}"] = dig(prof, f"cred.{k}")
    for k, _ in SEC_OFFSET[1]:
        flat[f"offset.{k}"] = dig(prof, f"offset.{k}")

    # 路由段
    flat["route.tcp_zerocopy.attempts"] = dig(routes_exec, "tcp_zerocopy.attempts")
    flat["route.tcp_zerocopy.arm_sequence"] = dig(routes_exec, "tcp_zerocopy.arm_sequence")
    flat["route.tcp_zerocopy.post_receive_hold_iterations"] = \
        dig(routes_exec, "tcp_zerocopy.post_receive_hold_iterations")
    flat["route.select_stack.waiter_shift"] = ws
    flat["route.select_stack.compact_waiter"] = cw
    flat["route.select_stack.enter_delay_us"] = dig(routes_exec, "select_stack.enter_delay_us")
    flat["route.select_stack.timeout_us"] = dig(routes_exec, "select_stack.timeout_us")
    for k in ("waiter_off", "buffer_size", "task_offset", "lock_offset"):
        flat[f"route.multicast_waiter.{k}"] = dig(prof, f"route.multicast_waiter.{k}")

    meta = {"route": route_token, "fallback": fb_token, "flat": flat}
    return build_document(flat, route_token, release), meta


def main() -> int:
    ap = argparse.ArgumentParser(description="HOCON profile → GLK1(v2) 二进制")
    ap.add_argument("--dump", metavar="BIN", help="解码并打印一个 GLK1 文件")
    ap.add_argument("--assets", default=str(ASSETS_DEFAULT), help="kernel_profiles 目录")
    ap.add_argument("--profile", default=PROFILE_DEFAULT)
    ap.add_argument("--route", choices=sorted(ROUTE_WIRE), help="覆盖 profile 里的主路由")
    ap.add_argument("--out", help="输出 .bin 路径")
    args = ap.parse_args()

    if args.dump:
        print_dump(pathlib.Path(args.dump).read_bytes())
        return 0

    blob, meta = assemble(pathlib.Path(args.assets), args.profile, args.route)
    print(f"[*] route={meta['route']}  fallback={meta['fallback']}")
    # 自校验：解码回来，确认头部/路由/尾部无冗余
    d = decode_document(blob)
    assert d["middleware"] == ROUTE_WIRE[meta["route"]], "middleware 不符"
    assert d["consumed"] == d["size"], "编码存在未消费字节"
    assert d["frontend"] == FRONTEND_ROOT_CHILD and d["backend"] == BACKEND_CVE_2026_43499
    print(f"[+] 自校验通过：{d['size']} 字节，{len(d['sections'])} 个段")
    for name, ents in d["sections"].items():
        print(f"      {name:<28} {len(ents):>2} 项")

    if args.out:
        p = pathlib.Path(args.out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(blob)
        print(f"[+] 写出 {p}（{len(blob)} 字节）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
