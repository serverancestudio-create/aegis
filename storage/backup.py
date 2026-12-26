"""Database backup / restore / migrate."""
from __future__ import annotations

import datetime as _dt
import os
import shutil
from pathlib import Path

from core import config
from core.errors import AegisError
from storage.database import connect, init_db
from storage.migrations import apply, schema_version


def backup(encrypt: bool = False) -> str:
    src = Path(config.db_path())
    if not src.exists():
        raise AegisError("database not found")
    out_dir = config.data_dir() / "backups"
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(out_dir, 0o700)
    except OSError:
        pass
    # flush WAL so the read below is consistent
    con = connect(src)
    try:
        con.execute("PRAGMA wal_checkpoint(FULL)")
    finally:
        con.close()
    ts = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    data = src.read_bytes()          # single read; NO plaintext copy when encrypting
    if encrypt:
        from security.crypto_store import encrypt_bytes
        dst = out_dir / f"aegis-{ts}.db.enc"
        dst.write_bytes(encrypt_bytes(data))
    else:
        dst = out_dir / f"aegis-{ts}.db"
        dst.write_bytes(data)
    try:
        os.chmod(dst, 0o600)
    except OSError:
        pass
    return str(dst)


def restore(path: str, encrypted: bool = False) -> None:
    p = Path(path)
    if not p.exists():
        raise AegisError(f"backup not found: {path}")
    data = p.read_bytes()
    if encrypted:
        from security.crypto_store import decrypt_bytes
        data = decrypt_bytes(data)
    tmp = Path(config.db_path()).with_suffix(".restore-tmp")
    tmp.write_bytes(data)
    # validate before replacing
    init_db(tmp)
    con = connect(tmp)
    try:
        if schema_version(con) < 2:
            apply(con)
    finally:
        con.close()
    shutil.copy2(tmp, config.db_path())
    tmp.unlink(missing_ok=True)


def migrate() -> int:
    init_db(config.db_path())
    con = connect(config.db_path())
    try:
        return apply(con)
    finally:
        con.close()
