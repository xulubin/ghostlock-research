#!/usr/bin/env python3
"""Capture the short-lived `slock` file the guide tool creates.

The tool creates a 256-byte `slock` in its working directory, writes to it and deletes it
within roughly one second. This watcher copies each new version to a timestamped file so
runs can be compared.

Usage:
    python capture_slock.py --watch "D:\\path\\to\\Start_Flash_Tools" --save ".\\captured"
"""

from __future__ import annotations

import argparse
import os
import shutil
import time
from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

TARGET_FILE = "slock"


class SlockCapturer(FileSystemEventHandler):
    def __init__(self, save_dir: Path) -> None:
        self.save_dir = save_dir
        self.save_dir.mkdir(parents=True, exist_ok=True)

    def _maybe(self, event) -> None:
        if event.is_directory:
            return
        if os.path.basename(event.src_path).lower() != TARGET_FILE:
            return
        self._copy(event.src_path)

    def on_created(self, event) -> None:
        self._maybe(event)

    def on_modified(self, event) -> None:
        self._maybe(event)

    def _copy(self, src: str) -> None:
        stamp = time.strftime("%Y%m%d_%H%M%S")
        # microsecond suffix avoids collisions when create+modify fire in the same second
        unique = f"{stamp}_{int(time.time_ns() % 1_000_000):06d}"
        dest = self.save_dir / f"slock_{unique}.bin"
        try:
            shutil.copy2(src, dest)
            print(f"[+] captured {src} -> {dest}")
        except OSError as exc:
            print(f"[!] copy failed ({exc}); file may have been deleted already")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--watch", required=True, help="directory containing the tool and its slock file")
    parser.add_argument("--save", default="./captured", help="directory to store captured copies")
    args = parser.parse_args()

    handler = SlockCapturer(Path(args.save))
    observer = Observer()
    observer.schedule(handler, args.watch, recursive=True)
    observer.start()
    print(f"[*] watching {args.watch} for {TARGET_FILE!r} (Ctrl-C to stop)")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        observer.stop()
        observer.join()


if __name__ == "__main__":
    main()
