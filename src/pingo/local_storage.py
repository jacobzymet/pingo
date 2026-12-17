"""Bounded reads and private atomic replacement for small local configuration files."""

import os
import stat
import tempfile
from pathlib import Path

from .permissions import private_file


def read_regular(path: Path, limit: int) -> bytes:
    """Read at most limit bytes of a regular file; never wait for a FIFO writer."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode):
            raise ValueError("configuration must be a regular file")
        if metadata.st_size <= limit:
            data = stream.read(limit + 1)
            if len(data) <= limit:
                return data
        raise ValueError(f"configuration exceeds the {limit}-byte limit")


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Replace the destination only after the private, same-directory copy is flushed."""
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".pingo-", suffix=".tmp")
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            private_file(temporary)  # Set the Windows ACL before writing any content.
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def atomic_write(path: Path, text: str) -> None:
    atomic_write_bytes(path, text.encode("utf-8"))
