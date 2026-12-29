# Project Moonlight

**Independent research on the early boot chain of Huawei Kirin 990 (LIO) Android devices**
— reverse-engineering notes, tooling and an offline re-implementation study on personally owned hardware.

> Scope: all work below is conducted on devices I own, for educational and security-research purposes.
> No vendor-proprietary firmware, signing keys or exploit payloads are distributed in this repository.

---

## Overview

This repository documents my attempt to understand *why* a third-party "boot guide" tool can put a
locked Honor V30 (Kirin 990, OXF-AN00) into a state where the bootloader can be erased and a Magisk-patched
ramdisk flashed — without any official unlock code. The investigation follows two tracks:

1. **Black-box analysis of the vendor tool** — what it writes to disk, what it sends over USB and what it
   talks to on the network.
2. **BootROM research** — reproducing the known Huawei BootROM flaws on Kirin 990 and working toward a
   BootROM dump and xloader decryption path.

Everything is recorded as it happens, including dead ends. The notes are written to be reproducible by
another researcher with the same hardware.

---

## Hardware & target

| Item | Value |
| --- | --- |
| Device | Honor V30, OXF-AN00 (`a11/cn`) |
| SoC | HiSilicon Kirin 990 (LIO), LPMCU = Cortex-M3 |
| Firmware | Magic UI 4.0.0.187 (C00E177R5P5), Android 10 |
| Initial lock state | `FB LockState: LOCKED`, `USER LockState: LOCKED` |
| USB download mode | VID `0x12D1` / PID `0x3609`, COM port |
| Workstation | Windows 11 + Python + low-cost USB/UART capture setup |

---

## Repository layout

```
project-moonlight/
├── README.md                 <- this file
├── notes/
│   ├── unlock-flow.md        <- end-to-end procedure that worked (erase xloader + Magisk ramdisk)
│   ├── tool-behavior.md      <- what the "guide" tool does: files, USB trace, network
│   └── bootrom-kirin990.md   <- BootROM vulnerability work and current blockers
├── tooling/
│   ├── capture_slock.py      <- file-watcher that grabs the 256-byte `slock` session file
│   └── xmodem/
│       └── kirin990_xmodem.py<- head/data/tail/inquiry packet builder + transport
└── artifacts/                <- hashes and metadata only (no copyrighted binaries)
```

---

## Key findings so far

### 1. The unlock path is a *guide* step, not a standard fastboot unlock

The working procedure on my unit was:

1. Put the phone into the vendor USB download mode (`com1.0`).
2. Run the V4.3 tool's `990-4G guide-v0` routine. Its log shows `connecting to server (正在连接服务器) / waiting for server response (等待服务器响应)`
   while it is writing the guide.
3. The phone reboots to fastboot; `fastboot erase xloader` returns `Finished`.
4. Extract `ramdisk.img` from `OXF-LGRP3-CHN 11.0.0.187` `UPDATE.APP` (partition #38), patch it with
   Magisk 28001, flash it with `fastboot flash ramdisk`, then `fastboot oem boot`.

So the whole capability hinges on the *guide* step — something the tool does over the USB download
protocol, not on an official unlock service. That is what this repo tries to explain and, if possible,
re-implement locally.

### 2. What the tool leaves behind on disk

File-system monitoring shows the tool touching `KIRIN\{990,985,710}\boot0..boot4` and then creating a
**256-byte `slock` file** in its directory, which is deleted about a second later.

| Artifact | Size | Observation |
| --- | --- | --- |
| `990_boot0` | 242,468 B | high-entropy, not a plaintext image (encrypted/authenticated) |
| `990_boot1` | 40,976 B | high-entropy |
| `990_boot2` | 3,399,824 B | high-entropy |
| `990_boot3` | 388,880 B | high-entropy |
| `slock` (captured twice) | 256 B | random-looking; two captures share SHA-256 `8F379D2E…`, a third differs |

The `slock` captures being identical across two different sessions and different on a third strongly
suggests a per-session server token or key rather than a firmware image. Reproducing the guide offline
therefore requires understanding that session exchange — which is the open question of this project.

### 3. The guide runs over an XMODEM-like protocol

A serial capture of the tool's COM port (921600 8N1) shows the exact framing:

- head chunk `FE 00 FF 01 00 03 B3 14 00 02 20 00 B0 B4`
  → `0xFE`, seq 0 / ~seq `0xFF`, type 1, length `0x0003B314` (≈ 242 KB), address `0x00022000`,
  then XMODEM-CRC16.
- data chunks `DA nn ~nn <1024 bytes> <CRC16>`, each acknowledged with `AA`.

This is the same framing documented in *"How To Tame Your Unicorn"* for Huawei BootROM USB download
mode. My independent CRC16 implementation reproduces the observed checksum bytes exactly, which confirms
the packet layout.

### 4. Kirin 990 BootROM: still vulnerable, but exploitation is blind

Reproducing the published validation table over the serial link:

```
valid head    -> 0xAA
invalid head  -> 0x07   (address rejected, but state is not reset)
data chunk    -> 0x55   (still accepted  => Head Re-Send State Machine Confusion present)
```

The vulnerability is there on Kirin 990, consistent with the paper. The hard part on 990 is that the
LPMCU memory layout is unknown: the stack-top/LR offsets published for Kirin 710/980 do not carry over,
so the current work is on the blind side of the paper:

- extend the tooling to implement the `0xCD` **Inquiry** command (returns 4 bytes from `0x21e04`),
- scan for the SRAM boundary by writing single bytes to increasing addresses and watching for USB drop,
- and only then attempt a stack/LR overwrite with a `while(1)` shellcode parked at `0x22000`.

Progress, failed attempts and the exact packet dumps are kept in `notes/bootrom-kirin990.md`.

---

## Tooling

- `tooling/capture_slock.py` — watchdog-based copier that renames each captured `slock` with a timestamp,
  so the short-lived file can be compared between runs.
- `tooling/xmodem/kirin990_xmodem.py` — packet builders for head / data / tail / inquiry chunks plus a
  serial transport with debug logging. Written from scratch against the observed wire format.

---

## Status & next steps

| Area | Status |
| --- | --- |
| Unlock procedure documented | done |
| Tool disk/USB behavior documented | done |
| Tool network exchange understood | **in progress** — need a capture that does not disturb the tool |
| `slock` role identified | **in progress** — per-session data, origin unknown |
| Kirin 990 BootROM vuln reproduced | done |
| Inquiry read primitive on 990 | todo |
| SRAM boundary + LR scan | todo |
| BootROM dump / xloader decryption | todo |

---

## Disclaimer

All research was performed on hardware I purchased and own. Results are shared for defensive and
educational purposes only. Nothing here is intended for use against devices you are not authorized
to test.
