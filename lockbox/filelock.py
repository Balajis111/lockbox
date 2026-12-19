"""A lock that makes programs take turns changing the same file."""

from __future__ import annotations

import os
import time
from contextlib import contextmanager
from pathlib import Path

if os.name == "nt":
    import msvcrt

    def _try_lock(handle: int) -> None:
        msvcrt.locking(handle, msvcrt.LK_NBLCK, 1)

    def _unlock(handle: int) -> None:
        msvcrt.locking(handle, msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _try_lock(handle: int) -> None:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def _unlock(handle: int) -> None:
        fcntl.flock(handle, fcntl.LOCK_UN)


@contextmanager
def exclusive_lock(path: Path, timeout: float):
    """Hold a lock on path, or raise TimeoutError if others keep it too long.

    The operating system owns the lock and releases it if the program crashes, so
    a leftover lock file never blocks anyone. The empty file is left in place on
    purpose: deleting it could let two programs lock two different files.
    """
    handle = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        deadline = time.monotonic() + timeout
        while True:
            try:
                _try_lock(handle)
                break
            except (BlockingIOError, PermissionError):  # held by someone else
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"{path} is locked by another program") from None
                time.sleep(0.05)
        try:
            yield
        finally:
            _unlock(handle)
    finally:
        os.close(handle)
