"""Encrypted backups: AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC).

File format: b"AEGISM1" + 32-byte HMAC tag + openssl-CBC ciphertext.
MAC is verified BEFORE decryption (tamper -> AegisError). Legacy files
without the magic prefix are still readable (CBC-only, documented).
"""
from __future__ import annotations

import hashlib
import hmac
import shutil
import subprocess

from core.errors import AegisError
from security.secrets import get_or_create_key

_MAGIC = b"AEGISM1"


def available() -> bool:
    return shutil.which("openssl") is not None


def _mac_key() -> bytes:
    master = get_or_create_key().read_text("utf-8").strip().encode()
    return hmac.new(master, b"aegis-backup-mac", hashlib.sha256).digest()


def _cbc(data: bytes, decrypt: bool) -> bytes:
    key = get_or_create_key()
    args = ["openssl", "enc"] + (["-d"] if decrypt else []) + \
           ["-aes-256-cbc", "-pbkdf2"] + \
           ([] if decrypt else ["-salt"]) + ["-pass", f"file:{key}"]
    r = subprocess.run(args, input=data, capture_output=True, timeout=120)
    if r.returncode != 0:
        raise AegisError("decrypt failed (wrong key or corrupted file)"
                         if decrypt else "openssl encrypt failed")
    return r.stdout


def encrypt_bytes(data: bytes) -> bytes:
    if not available():
        raise AegisError("openssl not available")
    ct = _cbc(data, False)
    tag = hmac.new(_mac_key(), ct, hashlib.sha256).digest()
    return _MAGIC + tag + ct


def decrypt_bytes(data: bytes) -> bytes:
    if not available():
        raise AegisError("openssl not available")
    if data[:len(_MAGIC)] == _MAGIC:
        tag, ct = data[len(_MAGIC):len(_MAGIC) + 32], data[len(_MAGIC) + 32:]
        expect = hmac.new(_mac_key(), ct, hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expect):
            raise AegisError("backup authentication failed "
                             "(tampered file or wrong key)")
        return _cbc(ct, True)
    return _cbc(data, True)             # legacy CBC-only backup

