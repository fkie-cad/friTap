"""Pull an Android library over adb and learn its MiniDebugInfo symbols into the cache.

The library is copied into a private temporary directory (removed afterwards),
size-capped before and after the pull, and the resulting entry is merged into
a :class:`friTap.learned_offsets.LearnedOffsetsStore` with its normal
``record`` + ``save`` API, so concurrent friTap processes keep their entries.
"""

from __future__ import annotations

import logging
import os
import subprocess
import tempfile
from typing import Optional

from ..android import run_adb
from ..learned_offsets import LearnedOffsetsStore
from .minidebuginfo import MAX_LIBRARY_BYTES, learned_entry_from_library

logger = logging.getLogger("friTap.symbols")

STAT_TIMEOUT_S = 10
PULL_TIMEOUT_S = 120


def _adb(serial: str, *args: str) -> list:
    return ["adb", "-s", serial, *args]


def remote_library_size(serial: str, device_path: str) -> Optional[int]:
    """Size of *device_path* on the device, or None when it cannot be stat'ed."""
    try:
        result = run_adb(_adb(serial, "shell", "stat", "-c", "%s", device_path),
                         capture_output=True, text=True, timeout=STAT_TIMEOUT_S, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("adb stat %s failed: %s", device_path, exc)
        return None
    text = str(result.stdout or "").strip()
    return int(text) if result.returncode == 0 and text.isdigit() else None


def pull_library(serial: str, device_path: str, dest_dir: str,
                 max_bytes: int = MAX_LIBRARY_BYTES) -> Optional[str]:
    """``adb pull`` *device_path* into *dest_dir*; the local path, or None on failure/oversize."""
    size = remote_library_size(serial, device_path)
    if size is not None and size > max_bytes:
        logger.warning("%s is %d bytes (limit %d); not pulled", device_path, size, max_bytes)
        return None
    local_path = os.path.join(dest_dir, os.path.basename(device_path) or "library.so")
    try:
        result = run_adb(_adb(serial, "pull", device_path, local_path),
                         capture_output=True, text=True, timeout=PULL_TIMEOUT_S, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        logger.warning("adb pull %s failed: %s", device_path, exc)
        return None
    return _checked_local_file(result, device_path, local_path, max_bytes)


def _checked_local_file(result, device_path: str, local_path: str, max_bytes: int) -> Optional[str]:
    if result.returncode != 0 or not os.path.isfile(local_path):
        logger.warning("adb pull %s failed: %s", device_path, str(result.stderr or "").strip())
        return None
    if os.path.getsize(local_path) > max_bytes:
        logger.warning("pulled %s exceeds %d bytes; ignored", device_path, max_bytes)
        return None
    return local_path


def _record(entry: Optional[dict], cache: LearnedOffsetsStore) -> Optional[str]:
    if entry is None:
        return None
    key = cache.record(entry)
    if key is not None and not cache.save():
        logger.warning("learned %s but could not write %s", entry["module"], cache.path)
    if key is not None:
        names = sorted([*entry.get("functions", {}), *entry.get("rvas", {})])
        logger.info("Learned %s for %s from .gnu_debugdata", ", ".join(names), entry["module"])
    return key


def learn_from_local_library(path: str, module_name: str,
                             cache: Optional[LearnedOffsetsStore] = None) -> Optional[str]:
    """Learn from a library file on this host; the cache key, or None."""
    cache = cache if cache is not None else LearnedOffsetsStore()
    return _record(learned_entry_from_library(path, module_name), cache)


def learn_from_device_library(serial: str, device_path: str, module_name: str,
                              cache: Optional[LearnedOffsetsStore] = None) -> Optional[str]:
    """Pull *device_path* from device *serial* and merge its minidebuginfo entry into *cache*.

    Returns the cache key, or None when the pull failed or the library has no
    usable ``.gnu_debugdata`` symbols. Never raises for device or parse errors.
    """
    with tempfile.TemporaryDirectory(prefix="fritap-minidebuginfo-") as tmp:
        local_path = pull_library(serial, device_path, tmp)
        if local_path is None:
            return None
        return learn_from_local_library(local_path, module_name, cache)
