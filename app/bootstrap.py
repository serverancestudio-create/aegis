"""Bootstrap: ensure data/config dirs + DB exist before any command."""
from __future__ import annotations

from core import config
from storage.database import init_db


def ensure_ready() -> None:
    config.data_dir()
    config.config_dir()
    init_db(config.db_path())
