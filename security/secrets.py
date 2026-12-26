"""Local secret-key management for encrypted backups (chmod 600, never logged)."""
from __future__ import annotations

import os
import secrets
from pathlib import Path

from core import config


def key_path() -> Path:
    return config.config_dir() / "backup.key"


def get_or_create_key() -> Path:
    kp = key_path()
    if not kp.exists():
        kp.write_text(secrets.token_hex(32), encoding="utf-8")
        os.chmod(kp, 0o600)
    return kp
