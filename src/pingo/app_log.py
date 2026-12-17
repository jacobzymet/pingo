"""Bounded desktop diagnostics; never persist messages or packet payloads."""

import json
import os
import stat
import threading
import time
from collections import deque
from pathlib import Path

from .permissions import private_directory, private_file


class AppLog:
    def __init__(self, root, max_bytes=1024 * 1024, backups=3):
        if type(max_bytes) is not int or max_bytes < 1 or type(backups) is not int or backups < 0:
            raise ValueError("invalid log rotation settings")
        self.root = Path(root)
        self.path = self.root / "app.jsonl"
        self.max_bytes, self.backups = max_bytes, backups
        self.lock = threading.RLock()
        self.error = ""
        try:
            self._safe()
            private_directory(self.root)
        except (OSError, ValueError) as exc:
            self.error = str(exc)

    def _paths(self):
        return [self.path, *(self.root / f"app.jsonl.{i}" for i in range(1, self.backups + 1))]

    def _safe(self):
        for path in [self.root, *self._paths()]:
            try:
                metadata = path.lstat()
            except FileNotFoundError:
                continue
            if stat.S_ISLNK(metadata.st_mode) or getattr(metadata, "st_file_attributes", 0) & 0x400:
                raise OSError("Log paths must not be symbolic links")
            expected = stat.S_ISDIR if path == self.root else stat.S_ISREG
            if not expected(metadata.st_mode):
                raise OSError("Log storage must use a directory and regular files")

    @staticmethod
    def _open(path, *, append=False):
        flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        flags |= getattr(os, "O_BINARY", 0)
        flags |= (os.O_APPEND | os.O_WRONLY | os.O_CREAT) if append else os.O_RDONLY
        fd = os.open(path, flags, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("Log must be a regular file")
            return os.fdopen(fd, "ab" if append else "rb")
        except BaseException:
            os.close(fd)
            raise

    def _tail(self, path):
        # Legacy or externally enlarged files must not make the log viewer read
        # unbounded data. Drop only an incomplete first record at the cutoff.
        with self._open(path) as stream:
            start = max(0, os.fstat(stream.fileno()).st_size - self.max_bytes)
            partial = False
            if start:
                stream.seek(start - 1)
                partial = stream.read(1) != b"\n"
            data = stream.read(self.max_bytes)
        if partial:
            data = data.partition(b"\n")[2]
        return data.split(b"\n")

    def write(self, event):
        kind = event.get("event")
        if kind in ("traffic", "progress"):
            return
        record = {
            "at": event.get("at", time.time()),
            "event": kind,
            "level": event.get("level", "error" if kind == "error" else "info"),
        }
        # Explicit fields only: no keys, application messages, filenames or packet hex.
        for field in (
            "state", "action", "code", "peer", "size", "version", "platform", "reason",
        ):
            if field in event:
                value = event[field]
                if isinstance(value, str):
                    record[field] = value[:4096]
                elif type(value) in (int, float, bool):
                    record[field] = value
        if kind in ("error", "log"):
            record["text"] = str(event.get("text", ""))[:4096]
        line = (json.dumps(record, ensure_ascii=True) + "\n").encode("ascii")
        with self.lock:
            try:
                self._safe()
                if len(line) > self.max_bytes:
                    raise OSError("diagnostic record exceeds log size limit")
                size = self.path.stat().st_size if self.path.exists() else 0
                separator = b""
                if size:
                    with self._open(self.path) as stream:
                        stream.seek(-1, os.SEEK_END)
                        if stream.read(1) != b"\n":
                            separator = b"\n"
                if size + len(separator) + len(line) > self.max_bytes:
                    paths = self._paths()
                    if not self.backups:
                        self.path.unlink()
                    for i in range(self.backups, 0, -1):
                        if paths[i - 1].exists():
                            os.replace(paths[i - 1], paths[i])
                    separator = b""
                with self._open(self.path, append=True) as stream:
                    private_file(self.path)
                    stream.write(separator + line)
                self.error = ""
            except OSError as exc:
                self.error = str(exc)

    def read(self, limit=300):
        records = deque(maxlen=limit)
        with self.lock:
            try:
                self._safe()
                for path in reversed(self._paths()):
                    if not path.exists():
                        continue
                    for line in self._tail(path):
                        try:
                            record = json.loads(line.decode("utf-8"))
                            if isinstance(record, dict):
                                records.append(record)
                        except (ValueError, RecursionError):
                            continue  # An interrupted or invalid record does not hide later ones.
            except OSError as exc:
                self.error = str(exc)
        return {"records": list(records), "path": str(self.path), "error": self.error}
