"""Centralized Windows-safe atomic file I/O and corrupt-file quarantine helpers.

Provides:
- `clear_readonly_attribute`: clears NTFS/POSIX read-only flags before overwrite/unlink.
- `replace_with_retry`: retries `os.replace()` on transient Windows sharing/AV locks
  (`PermissionError` / `WinError 5` / `WinError 32`) with incremental backoff.
- `atomic_write_text` / `atomic_write_json` / `atomic_copy_file`: writes to a sibling
  temp file, calls `flush()` + `os.fsync()` before closing, and swaps atomically via
  `replace_with_retry`.
- `interprocess_dir_lock`: keeps the Hub and `ach_core` (inside the game) from replacing the
  same `achievements.json` at once.
- `quarantine_corrupt_file`: isolates corrupt JSON/data files to a timestamped
  `*.corrupt-<timestamp>` sibling so user data is never silently wiped.
"""

from __future__ import annotations

import ctypes
import errno
import json
import os
import shutil
import stat
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

DEFAULT_REPLACE_ATTEMPTS = 5
DEFAULT_RETRY_BASE_DELAY = 0.05

_RETRYABLE_WINERRORS = frozenset({5, 32})
_RETRYABLE_ERRNOS = frozenset({errno.EACCES, errno.EPERM})


DIR_LOCK_FILENAME = ".ach_write.lock"
_DIR_LOCK_BUSY_WINERRORS = frozenset({5, 32, 303})  # being deleted, held by someone, delete pending


@contextmanager
def interprocess_dir_lock(folder: Path, *, timeout: float = 2.0) -> Iterator[None]:
    """Hold the lock that `SaveDirLock` in ach_core/ach_core_persistence.cpp also takes.

    The lock is a file opened without sharing; Windows deletes it when the holder closes it or
    crashes, so it cannot go stale. Raises `OSError` if it stays busy for `timeout` seconds.
    """
    if sys.platform != "win32":
        yield
        return

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create_file = kernel32.CreateFileW
    create_file.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                            ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    create_file.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]

    path = os.path.abspath(str(Path(folder) / DIR_LOCK_FILENAME))
    deadline = time.monotonic() + timeout
    while True:
        # GENERIC_WRITE | DELETE, no sharing, OPEN_ALWAYS, HIDDEN | DELETE_ON_CLOSE
        handle = create_file(path, 0x40010000, 0, None, 4, 0x04000002, None)
        if handle != ctypes.c_void_p(-1).value:
            break
        code = ctypes.get_last_error()
        if code not in _DIR_LOCK_BUSY_WINERRORS or time.monotonic() >= deadline:
            raise ctypes.WinError(code)
        time.sleep(0.005)
    try:
        yield
    finally:
        kernel32.CloseHandle(handle)


def clear_readonly_attribute(path: Path) -> None:
    """Clear the Windows/POSIX read-only flag on an existing path before overwrite or unlink."""
    try:
        p = Path(path)
        if p.exists():
            mode = p.stat().st_mode
            if not (mode & stat.S_IWRITE):
                os.chmod(p, mode | stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass


def _is_retryable_replace_error(exc: OSError) -> bool:
    if isinstance(exc, PermissionError):
        return True
    if getattr(exc, "winerror", None) in _RETRYABLE_WINERRORS:
        return True
    if exc.errno in _RETRYABLE_ERRNOS:
        return True
    return False


def replace_with_retry(
    src: Path,
    dst: Path,
    *,
    max_attempts: int = DEFAULT_REPLACE_ATTEMPTS,
    base_delay: float = DEFAULT_RETRY_BASE_DELAY,
) -> None:
    """Atomically replace `dst` with `src`, retrying on transient Windows lock/AV errors."""
    attempts = max(1, int(max_attempts))
    src_path = Path(src)
    dst_path = Path(dst)

    for attempt in range(1, attempts + 1):
        clear_readonly_attribute(src_path)
        clear_readonly_attribute(dst_path)
        try:
            os.replace(src_path, dst_path)
            return
        except OSError as exc:
            if attempt >= attempts or not _is_retryable_replace_error(exc):
                raise
            time.sleep(base_delay * attempt)


def read_text_with_retry(path: Path, *, encoding: str = "utf-8", timeout: float = 2.0) -> str:
    """Read a file, waiting out a short exclusive lock. Raises `OSError` if it stays locked."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            return Path(path).read_text(encoding=encoding)
        except OSError as exc:
            if not _is_retryable_replace_error(exc) or time.monotonic() >= deadline:
                raise
            time.sleep(0.05)


def _unlink_quietly(path: Path) -> None:
    try:
        if path.exists():
            clear_readonly_attribute(path)
            path.unlink()
    except OSError:
        pass


def atomic_write_text(
    path: Path,
    text: str,
    *,
    prefix: str = ".atomic_",
    encoding: str = "utf-8",
    newline: str = "\n",
    max_attempts: int = DEFAULT_REPLACE_ATTEMPTS,
    base_delay: float = DEFAULT_RETRY_BASE_DELAY,
) -> Path:
    """Write `text` atomically to `path` with `flush()` + `os.fsync()` + retry/backoff."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=prefix, suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline=newline) as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        replace_with_retry(tmp_path, target, max_attempts=max_attempts, base_delay=base_delay)
    except Exception:
        _unlink_quietly(tmp_path)
        raise
    return target


def atomic_write_json(
    path: Path,
    payload: Any,
    *,
    prefix: str = ".json_",
    indent: int = 2,
    sort_keys: bool = False,
    ensure_ascii: bool = False,
    max_attempts: int = DEFAULT_REPLACE_ATTEMPTS,
    base_delay: float = DEFAULT_RETRY_BASE_DELAY,
) -> Path:
    """Serialize `payload` as UTF-8 JSON and write it atomically with `fsync` + retry."""
    text = json.dumps(payload, indent=indent, ensure_ascii=ensure_ascii, sort_keys=sort_keys) + "\n"
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:  # half of an emoji (\\ud83d) from another program: keep it as an escape
        text = json.dumps(payload, indent=indent, ensure_ascii=True, sort_keys=sort_keys) + "\n"
    return atomic_write_text(
        path,
        text,
        prefix=prefix,
        max_attempts=max_attempts,
        base_delay=base_delay,
    )


def atomic_copy_file(
    source: Path,
    dest: Path,
    *,
    prefix: str = ".copy_",
    max_attempts: int = DEFAULT_REPLACE_ATTEMPTS,
    base_delay: float = DEFAULT_RETRY_BASE_DELAY,
) -> Path:
    """Atomically copy `source` to `dest` via a sibling temp file with `fsync` + retry."""
    src_path = Path(source)
    dst_path = Path(dest)
    dst_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=prefix, suffix=".tmp", dir=str(dst_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with src_path.open("rb") as sf, os.fdopen(fd, "wb") as df:
            shutil.copyfileobj(sf, df, length=65536)
            df.flush()
            os.fsync(df.fileno())
        try:
            shutil.copystat(src_path, tmp_path)
        except OSError:
            pass
        replace_with_retry(tmp_path, dst_path, max_attempts=max_attempts, base_delay=base_delay)
    except Exception:
        _unlink_quietly(tmp_path)
        raise
    return dst_path


def _corrupt_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")


def quarantine_corrupt_file(path: Path, *, move: bool = True) -> Optional[Path]:
    """Preserve a corrupt file at `<name>.corrupt-<timestamp>`.

    When `move=True` (default, suitable for self-healing config/manifest stores), moves the
    file out of the way so subsequent saves do not overwrite the corrupt copy.
    When `move=False` (suitable for critical user data like `achievements.json`), creates
    a timestamped backup copy while leaving the original path untouched. An identical copy is
    reused, because the live watcher retries every second while the file stays damaged.
    """
    target = Path(path)
    if not target.is_file():
        return None

    if not move:
        try:
            content = target.read_bytes()
            for old in target.parent.glob(f"{target.name}.corrupt-*"):
                if old.stat().st_size == len(content) and old.read_bytes() == content:
                    return old
        except OSError:
            pass

    stamp = _corrupt_timestamp()
    candidate = target.with_name(f"{target.name}.corrupt-{stamp}")
    counter = 1
    while candidate.exists():
        candidate = target.with_name(f"{target.name}.corrupt-{stamp}_{counter}")
        counter += 1

    try:
        if move:
            try:
                replace_with_retry(target, candidate)
                return candidate
            except OSError:
                shutil.copy2(target, candidate)
                return candidate
        return atomic_copy_file(target, candidate)  # on the disk before the caller replaces the original
    except OSError:
        return None
