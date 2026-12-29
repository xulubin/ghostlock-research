# Unlock procedure — Honor V30 (OXF-AN00, Kirin 990)

Recorded end-to-end procedure that produced root on my own unit. Steps reproduce a
third-party "guide" tool's effect; the bootloader is not unlocked by a standard unlock code,
it is replaced through the vendor USB download mode.

## Environment

- Honor V30, OXF-AN00, Magic UI 4.0.0.187 (C00E177R5P5), Android 10.
- Vendor flash tool V4.3 with `990-4G guide-v0` routine.
- Firmware package `OXF-LGRP3-CHN 11.0.0.187` (`UPDATE.APP`).
- Magisk 28001 APK.

## Steps

1. Boot the phone into the vendor download port (`com1.0`).
2. Run the tool's `990-4G guide-v0` guide. The log shows repeated
   `guide write complete (写入引导完成)`, then `connecting to server (正在连接服务器)` / `waiting for server response (等待服务器响应)`, then the phone reboots
   to fastboot.
3. At the fastboot prompt:

   ```
   fastboot erase xloader        # -> Finished
   fastboot oem boot             # boots Android temporarily
   ```

4. Extract `ramdisk.img` from `UPDATE.APP` (partition #38) with the tool's extract function.
5. Push `ramdisk.img` to the phone, patch it with Magisk 28001, producing
   `magisk_patched-28001_*.img`.
6. `adb reboot` -> phone returns to `com1.0` -> run the guide again -> connect directly.
7. At fastboot:

   ```
   fastboot flash ramdisk magisk_patched-28001_*.img
   fastboot oem boot
   ```

## Observations

- `fastboot erase xloader` succeeds only after the guide step; the later flashing steps rely on
  the boot chain being in that state.
- `FB LockState` still reads `LOCKED` after the guide. The lock state reported by fastboot is not
  the thing the guide changes — the guide puts the device into a state where the xloader erase and
  boot attempt succeed.
- Repeating the procedure requires the guide step every time (each `adb reboot` -> guide ->
  flash cycle).

## Why this matters for the BootROM work

The guide step is an interaction over the USB download protocol (see
`notes/bootrom-kirin990.md`). Understanding what it transmits — and what it receives back from
the server — is the prerequisite for an offline re-implementation.
