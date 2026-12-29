#!/usr/bin/env python3
"""Kirin 990 USB download (XMODEM-like) packet builders and transport.

Framing was recovered from a serial capture of the vendor guide tool and cross-checked
against *How To Tame Your Unicorn*:

    head   : FE seq ~seq type len(4) addr(4) crc16
    data   : DA seq ~seq <1024 bytes> crc16
    tail   : ED seq ~seq crc16
    inquiry: CD seq ~seq crc16   -> device returns 4 bytes
"""

from __future__ import annotations

import binascii
import struct
import time
from dataclasses import dataclass

import serial


XMODEM_HEAD = 0xFE
XMODEM_DATA = 0xDA
XMODEM_TAIL = 0xED
XMODEM_INQUIRY = 0xCD
XMODEM_ACK = 0xAA
XMODEM_NAK_ADDR = 0x07
XMODEM_REJECT = 0x55

DOWNLOAD_BASE = 0x22000     # fixed xloader / payload destination
INQUIRY_PTR_ADDR = 0x21E04  # where the Inquiry handler reads its 4-byte value


def crc16(frame: bytes) -> bytes:
    """XMODEM-CRC identical to the device and to the vendor tool."""
    return binascii.crc_hqx(frame, 0).to_bytes(2, "big")


def build_head(addr: int, length: int, seq: int = 0, file_type: int = 1) -> bytes:
    frame = struct.pack(">BBBBII", XMODEM_HEAD, seq & 0xFF, (~seq) & 0xFF, file_type, length, addr)
    return frame + crc16(frame)


def build_data(payload: bytes, seq: int) -> bytes:
    body = payload.ljust(1024, b"\x00")[:1024]
    frame = struct.pack(">BBB", XMODEM_DATA, seq & 0xFF, (~seq) & 0xFF) + body
    return frame + crc16(frame)


def build_tail(seq: int) -> bytes:
    frame = struct.pack(">BBB", XMODEM_TAIL, seq & 0xFF, (~seq) & 0xFF)
    return frame + crc16(frame)


def build_inquiry(seq: int) -> bytes:
    frame = struct.pack(">BBB", XMODEM_INQUIRY, seq & 0xFF, (~seq) & 0xFF)
    return frame + crc16(frame)


@dataclass
class Transport:
    port: str
    baudrate: int = 115200
    timeout: float = 3.0
    log: bool = True

    ser: serial.Serial | None = None

    def open(self) -> None:
        self.ser = serial.Serial(self.port, self.baudrate, timeout=self.timeout, dsrdtr=True, rtscts=True)
        time.sleep(0.5)
        self.ser.reset_input_buffer()
        self.ser.reset_output_buffer()
        if self.log:
            print(f"[*] opened {self.port} @ {self.baudrate}")

    def close(self) -> None:
        if self.ser is not None:
            self.ser.close()
            self.ser = None

    def send(self, frame: bytes, read: int = 1) -> bytes:
        assert self.ser is not None
        self.ser.write(frame)
        time.sleep(0.05)
        resp = self.ser.read(read)
        if self.log:
            print(f"  > {frame[:16].hex()}{'..' if len(frame) > 16 else ''}  < {resp.hex() or '-'}")
        return resp

    def head(self, addr: int, length: int, seq: int = 0) -> bytes:
        return self.send(build_head(addr, length, seq))

    def data(self, payload: bytes, seq: int) -> bytes:
        return self.send(build_data(payload, seq))

    def tail(self, seq: int) -> bytes:
        return self.send(build_tail(seq))

    def inquiry(self, seq: int) -> bytes:
        return self.send(build_inquiry(seq), read=4)


def main() -> None:
    """Minimal demonstration: validate the head-resend condition on a device in USB download mode."""
    import argparse

    parser = argparse.ArgumentParser(description="Validate Kirin head-resend state machine on 990")
    parser.add_argument("port", help="COM port, e.g. COM3")
    parser.add_argument("--invalid-addr", type=lambda s: int(s, 0), default=0x000673C8)
    args = parser.parse_args()

    t = Transport(args.port)
    t.open()
    try:
        print("[1] valid head")
        t.head(DOWNLOAD_BASE, 4)
        print("[2] invalid head")
        t.head(args.invalid_addr, 4)
        print("[3] data chunk (expect 0x55 if vulnerable)")
        t.data(b"\x00\x00\x00\x00", 1)
    finally:
        t.close()


if __name__ == "__main__":
    main()
