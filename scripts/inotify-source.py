#!/usr/bin/env python3
"""Stream real inotify events as JSON Lines for the recovery engine."""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import signal
import struct
import sys
from typing import Dict


IN_NONBLOCK = 0o00004000
IN_CLOEXEC = 0o02000000
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_CLOSE_NOWRITE = 0x00000010
IN_OPEN = 0x00000020
IN_ACCESS = 0x00000001
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_Q_OVERFLOW = 0x00004000
IN_ISDIR = 0x40000000

WATCH_MASK = (
    IN_ACCESS
    | IN_MODIFY
    | IN_ATTRIB
    | IN_CLOSE_WRITE
    | IN_CLOSE_NOWRITE
    | IN_OPEN
    | IN_MOVED_FROM
    | IN_MOVED_TO
    | IN_CREATE
    | IN_DELETE
    | IN_DELETE_SELF
    | IN_MOVE_SELF
)

EVENT_HEADER = struct.Struct("=iIII")


class InotifySource:
    def __init__(self, roots: list[str]) -> None:
        self.roots = [os.path.abspath(root) for root in roots]
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.inotify_init1.restype = ctypes.c_int
        self.libc.inotify_init1.argtypes = [ctypes.c_int]
        self.libc.inotify_add_watch.restype = ctypes.c_int
        self.libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self.libc.inotify_rm_watch.restype = ctypes.c_int
        self.libc.inotify_rm_watch.argtypes = [ctypes.c_int, ctypes.c_int]
        self.fd = self.libc.inotify_init1(IN_CLOEXEC)
        if self.fd < 0:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        self.watch_paths: Dict[int, str] = {}
        self.stopping = False

    def add_watch(self, directory: str) -> int | None:
        try:
            watch_descriptor = self.libc.inotify_add_watch(
                self.fd,
                os.fsencode(directory),
                WATCH_MASK,
            )
        except OSError:
            return None
        if watch_descriptor < 0:
            return None
        self.watch_paths[watch_descriptor] = os.path.abspath(directory)
        return watch_descriptor

    def add_tree(self, root: str) -> int:
        count = 0
        if not os.path.isdir(root):
            raise FileNotFoundError(root)
        self.add_watch(root)
        count += 1
        for directory_path, directory_names, _filenames in os.walk(root):
            for directory_name in directory_names:
                full_path = os.path.join(directory_path, directory_name)
                if os.path.islink(full_path):
                    continue
                if self.add_watch(full_path) is not None:
                    count += 1
        return count

    def emit(self, message: dict) -> None:
        sys.stdout.write(json.dumps(message, separators=(",", ":"), ensure_ascii=False) + "\n")
        sys.stdout.flush()

    def decode_name(self, raw: bytes, name_length: int) -> str:
        if name_length <= 0:
            return ""
        name_bytes = raw[:name_length].split(b"\x00", 1)[0]
        return os.fsdecode(name_bytes)

    def handle_bytes(self, data: bytes) -> list[dict]:
        messages: list[dict] = []
        offset = 0
        while offset + EVENT_HEADER.size <= len(data):
            watch_descriptor, mask, cookie, name_length = EVENT_HEADER.unpack_from(data, offset)
            record_size = EVENT_HEADER.size + name_length
            if name_length < 0 or record_size > len(data) - offset:
                break
            name = self.decode_name(data[offset + EVENT_HEADER.size :], name_length)
            watch_path = self.watch_paths.get(watch_descriptor, "")
            full_path = os.path.join(watch_path, name) if name else watch_path
            is_directory = bool(mask & IN_ISDIR)

            if mask & IN_Q_OVERFLOW:
                messages.append({"type": "overflow", "mask": mask, "cookie": cookie})
            else:
                messages.append(
                    {
                        "type": "event",
                        "wd": watch_descriptor,
                        "mask": mask,
                        "cookie": cookie,
                        "name": name,
                        "path": full_path,
                        "isDir": is_directory,
                    }
                )

                if (mask & IN_CREATE) and is_directory and full_path not in self.watch_paths.values():
                    self.add_watch(full_path)

            offset += record_size
        return messages

    def run(self) -> int:
        watch_count = 0
        for root in self.roots:
            watch_count += self.add_tree(root)

        self.emit({"type": "ready", "watches": watch_count, "roots": self.roots})

        def stop_handler(_signum, _frame):
            self.stopping = True
            try:
                os.close(self.fd)
            except OSError:
                pass
            os._exit(0)

        signal.signal(signal.SIGTERM, stop_handler)
        signal.signal(signal.SIGINT, stop_handler)

        while not self.stopping:
            try:
                data = os.read(self.fd, 1 << 16)
            except InterruptedError:
                continue
            except OSError as error:
                if error.errno == 4:
                    continue
                raise
            if not data:
                continue
            for message in self.handle_bytes(data):
                self.emit(message)

        try:
            os.close(self.fd)
        except OSError:
            pass
        return 0


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Stream inotify events as JSON Lines")
    parser.add_argument("--root", action="append", required=True, help="directory root to watch")
    return parser.parse_args()


if __name__ == "__main__":
    arguments = parse_args()
    try:
        raise SystemExit(InotifySource(arguments.root).run())
    except Exception as error:  # noqa: BLE001 - report startup failure to the engine
        print(f"inotify-source: {type(error).__name__}: {error}", file=sys.stderr, flush=True)
        raise SystemExit(1)
