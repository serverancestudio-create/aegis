"""Safe zip extraction (blocks traversal, absolute paths, symlinks, bombs).

Adapted from the CST project's tested implementation.
"""
from __future__ import annotations

import os
import stat
import zipfile
from typing import Tuple


class UnsafeZipError(Exception):
    pass


DEFAULT_MAX_BYTES = 300 * 1024 * 1024
DEFAULT_MAX_FILES = 20000


def _is_symlink(zi: zipfile.ZipInfo) -> bool:
    return stat.S_ISLNK((zi.external_attr >> 16) & 0xFFFF)


def _validate_name(zi: zipfile.ZipInfo, dest: str) -> str:
    name = zi.filename
    if "\x00" in name or any(ord(c) < 32 for c in name):
        raise UnsafeZipError(f"control characters in entry: {name!r}")
    if name.startswith(("/", "\\")):
        raise UnsafeZipError(f"absolute path in zip: {name!r}")
    parts = name.replace("\\", "/").split("/")
    if ".." in parts:
        raise UnsafeZipError(f"path traversal in zip: {name!r}")
    target = os.path.realpath(os.path.join(dest, *parts))
    dr = os.path.realpath(dest)
    if not (target == dr or target.startswith(dr + os.sep)):
        raise UnsafeZipError(f"entry escapes destination: {name!r}")
    return target


def extract_safely(zip_path: str, dest: str,
                   max_bytes: int = DEFAULT_MAX_BYTES,
                   max_files: int = DEFAULT_MAX_FILES) -> Tuple[int, int]:
    os.makedirs(dest, exist_ok=True)
    files, total = 0, 0
    with zipfile.ZipFile(zip_path) as zf:
        infos = zf.infolist()
        if len(infos) > max_files:
            raise UnsafeZipError(f"too many entries: {len(infos)}")
        if sum(i.file_size for i in infos if not i.is_dir()) > max_bytes:
            raise UnsafeZipError("declared uncompressed size exceeds cap")
        for zi in infos:
            target = _validate_name(zi, dest)
            if zi.is_dir():
                os.makedirs(target, exist_ok=True)
                continue
            mode = (zi.external_attr >> 16) & 0o170000
            if mode not in (0, stat.S_IFREG) or _is_symlink(zi):
                raise UnsafeZipError(f"special entry: {zi.filename!r}")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with zf.open(zi) as src, open(target, "wb") as dst:
                while True:
                    chunk = src.read(64 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        raise UnsafeZipError("size cap exceeded (zip bomb?)")
                    dst.write(chunk)
            os.chmod(target, 0o644)
            files += 1
    return files, total
