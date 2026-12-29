# Guide tool behavior — files, USB, network

Black-box notes on the third-party "guide" tool. Everything below comes from file-system
monitoring, a serial capture of the tool's COM port, and packet observation during runs.

## File-system activity

When the guide button is pressed the tool modifies its bundled `KIRIN` images:

```
KIRIN\990\boot0
KIRIN\990\boot1
KIRIN\990\boot2
KIRIN\985\boot4
KIRIN\710\boot4
KIRIN\990\boot3
```

and then creates, writes and deletes a **256-byte `slock`** file in its directory
(created 22:50:19, modified 22:50:20, deleted 22:50:20).

Captured copies (via `tooling/capture_slock.py`):

| Capture | SHA-256 |
| --- | --- |
| `slock_20260201_233808` | `8F379D2E024D4B6A5E915ABA8F115BEC4E055FC097CF911DB85AA02649CA6D82` |
| `slock` (copy) | same as above |
| `slock_20260202_000625` | `B47BDA1D87588C1D780DE070F44EA49299238E1C9C1A8F4A768F1743218BB8C7` |

Two of three captures are identical and the third differs -> per-session data, likely a token or
key produced by the server exchange. Content is random-looking, not a firmware image.

The `KIRIN\...\boot*` files are 256 KB – 3.4 MB and high-entropy; they look like encrypted or
authenticated firmware stages, not plain ELF/bin images.

## USB / serial behavior

The tool talks to the phone over a COM port at **921600 8N1** using an XMODEM-like framing:

```
IRP_MJ_WRITE  FE 00 FF 01 00 03 B3 14 00 02 20 00 B0 B4   (head)
IRP_MJ_READ   AA
IRP_MJ_WRITE  DA 01 FE <1024 bytes> <crc16>                (data)
IRP_MJ_READ   AA
...
```

Head fields: `0xFE`, seq 0 / ~seq `0xFF`, type 1, length `0x0003B314` (242,452 bytes),
address `0x00022000`. CRC16 is XMODEM-CRC over the frame; an independent implementation of the
CRC reproduces the observed `B0 B4` bytes.

This is the same protocol family the paper describes for Kirin USB download mode, so the guide
is essentially a controlled firmware download over the BootROM protocol.

## Network behavior

The tool log shows `connecting to server (正在连接服务器). / waiting for server response (等待服务器响应)..` each time the guide runs, and it has an
account/login with an expiry. Capturing with Charles made the server response fail; the only
request ever observed was to `www.msftconnecttest.com` (a Windows connectivity probe). The tool
therefore likely validates TLS or is proxy-aware.

**Open**: identify the server endpoint and the content of the exchange — specifically whether
`slock` is the server's response. Until that is known, an offline re-implementation has to either
reproduce that exchange or understand what state it establishes on the device.

## Tooling that worked

- File-system monitoring (folder-watch): reliable, this is how `slock` was caught.
- Serial capture (COM port filter driver style logging): reliable, gives exact frames.
- Charles: interferes with the tool's request path; do not use it for the guide step.
