"""AEGIS configuration: XDG paths, env overrides, constants."""
from __future__ import annotations

import datetime as _dt
import os
from pathlib import Path

APP_NAME = "AEGIS"
APP_VERSION = "1.7.1"
PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _dir(env: str, default: Path) -> Path:
    d = Path(os.environ.get(env, str(default)))
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)          # private per-user directory
    except OSError:
        pass
    return d


def data_dir() -> Path:
    return _dir("AEGIS_DATA_DIR",
                Path.home() / ".local" / "share" / "aegis")


def config_dir() -> Path:
    return _dir("AEGIS_CONFIG_DIR",
                Path.home() / ".config" / "aegis")


def db_path() -> Path:
    return data_dir() / "aegis.db"


def evidence_dir() -> Path:
    d = data_dir() / "evidence"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def reports_dir() -> Path:
    d = data_dir() / "reports"
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def local_config() -> dict:
    """Optional local config (config.local.json, gitignored). Never logged."""
    import json
    f = PROJECT_ROOT / "config.local.json"
    try:
        return json.loads(f.read_text("utf-8"))
    except Exception:
        return {}


def model_path_from_config() -> str:
    env = os.environ.get("AEGIS_MODEL")
    if env and os.path.isfile(env):
        return env
    p = local_config().get("model_path", "")
    return p if p and os.path.isfile(p) else ""


def utcnow() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
