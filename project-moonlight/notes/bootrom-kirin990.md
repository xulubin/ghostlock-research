# Kirin 990 BootROM research notes

Target: Honor V30 / OXF-AN00, Kirin 990 (LIO). LPMCU is a Cortex-M3.
References: *How To Tame Your Unicorn* section 3.4 "Blind Exploitation on 990".

---

## 1. Entry: USB download mode

| Property | Value |
| --- | --- |
| VID / PID | `0x12D1` / `0x3609` |
| Transport | serial, 115200 8N1 (BootROM download protocol) |
| Response codes | `AA` ACK, `07` address error, `55` invalid command / frame |

Packet formats used throughout:

```
head   : FE seq ~seq type len(4) addr(4) crc16
data   : DA seq ~seq <1024 bytes> crc16
tail   : ED seq ~seq crc16
inquiry: CD seq ~seq crc16          -> device returns 4 bytes
```

CRC16 in all cases is XMODEM-CRC (`binascii.crc_hqx` over the frame, big-endian).

---

## 2. Vulnerability validation (reproduced on 990)

Published table expected from a **vulnerable** BootROM:

| Command | Vulnerable | Not vulnerable |
| --- | --- | --- |
| valid head | ACK | ACK |
| invalid head | NACK | NACK |
| data chunk | ACK | NACK |

Observed on my device:

```
[1] head  (0x22000, len=4)      -> 0xAA
[2] head  (0x000673C8, len=4)   -> 0x07   (invalid address rejected)
[3] data  (seq=1)               -> 0x55   (accepted => state machine not reset)
```

Root cause (from the paper, confirmed by the response pattern): a head chunk stores
`file_download_addr`, `file_download_length` etc. *before* validating the address, and an invalid
address does not reset `next_seq`. Sending a valid head (which moves the state machine to
`next_seq = 1`) followed by an invalid head therefore writes an arbitrary destination address while
keeping the download accepted.

Consequence: a **write-what-where** primitive into the BootROM address space.

---

## 3. Tail-chunk counter (attempted)

The paper describes tail chunks incrementing `latest_seen_seq` without a data copy, so repeated tail
chunks move the write address by `latest_seen_seq * 1024`. On my unit:

- data chunk `seq=1` -> `AA` (accepted)
- tail chunk `seq=2` -> `AA`
- a second tail chunk `seq=3` -> timeout, device stopped answering

So the naive "many tail chunks" variant wedges the session. This may be a sequencing detail
(e.g. the counter is checked against `total_frame_count` before the increment path completes), or the
device entered a state where it needed re-enumeration. Not resolved yet — the next attempt should
keep the session short and re-enter download mode between probes.

---

## 4. What did not work

- **Hard-coded 710/980 offsets.** `LR_STACK_ADDR = 0x673C8` and `PAYLOAD_JUMP_ADDR = 0x22005` are
  Kirin 710/980 values. On 990 the stack top differs and the LR location must be discovered
  blindly. Jumping to an uninitialised address only hard-faults the LPMCU (device needs a
  re-enumeration / short-connect to come back).
- **Starting with an LR overwrite.** Without a payload already present at the jump target, the
  overwrite just crashes. The shellcode must be downloaded to `0x22000` first.
- **Charles as the capture tool.** The guide tool's server request fails while Charles is in the
  path (the log shows `connecting to server (正在连接服务器) / waiting for server response (等待服务器响应)` then failure). The only request seen was a
  Windows connectivity probe (`www.msftconnecttest.com`), so the tool likely uses certificate
  validation or proxy awareness. Network capture has to happen below the proxy layer.

---

## 5. Next steps (planned order)

1. **Inquiry read primitive.** Send `CD seq ~seq crc16`; reply is 4 bytes, not an ACK — the transport
   must read the data phase instead of one status byte. The paper says the Inquiry handler reads the
   fixed address `0x21e04`, so moving that pointer with the write primitive turns Inquiry into a
   4-byte-per-request memory read.
2. **SRAM boundary scan.** With write-what-where, write one `0x00` byte at increasing addresses
   starting around `0x40000`; a hard fault drops USB, which marks the boundary. The highest
   writable address is the stack top.
3. **LR discovery.** Park a `while(1)` shellcode (`E7 FE` thumb) at `0x22000`, then write its address
   over candidate stack slots and watch for USB loss.
4. **BootROM dump.** Per the paper's Kirin 990 payload the dump pointer lives near `0x5d3fc`
   (stack top) with a first-run marker at `0x5d3f4`. At ~4 bytes/s the full dump is roughly 4 hours.
5. **xloader.** On 990 the xloader is encrypted from the first release; decryption goes through the
   Cortex-M3 FPB breakpoint + Debug Monitor route described in the paper (≈12 h for ~180 KB at the
   same read rate).

---

## 6. Captured artifacts

| File | Size | Note |
| --- | --- | --- |
| `slock` (x2 identical) | 256 B | SHA-256 `8F379D2E024D4B6A5E915ABA8F115BEC4E055FC097CF911DB85AA02649CA6D82` |
| `slock_20260202_000625` | 256 B | SHA-256 `B47BDA1D87588C1D780DE070F44EA49299238E1C9C1A8F4A768F1743218BB8C7` |
| `990_boot0` | 242,468 B | high entropy |
| `990_boot1` | 40,976 B | high entropy |
| `990_boot2` | 3,399,824 B | high entropy |
| `990_boot3` | 388,880 B | high entropy |
| `boot.img` | 25,966,872 B | `ANDROID!` header, standard boot image |

The `boot0..boot3` images being high-entropy is consistent with encrypted/authenticated firmware in
the Huawei secure boot chain; they were not modified, only hashed and recorded.

---

## 7. Open questions

- Is `slock` the output of the server exchange that the guide step depends on? If it is a signed
  per-device token, an offline re-implementation needs to reproduce or bypass that exchange — which
  would be a legitimate security finding, not a firmware copy.
- Why does the second tail chunk wedge the session on 990 when the paper's payload relies on many
  tail chunks? Possibly a difference between LIO and the 710/980 state machine that the paper did
  not hit (they moved addresses via the invalid-head path instead).
- Is `PROCESSOR`/stack region exactly `0x5d000`-ish? Only blind scanning will answer that.
