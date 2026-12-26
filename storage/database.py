"""SQLite database: connection + schema (v1)."""
from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS programs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  platform TEXT DEFAULT '',
  policy_url TEXT DEFAULT '',
  policy_checked_at TEXT DEFAULT '',
  rate_limit_rps REAL NOT NULL DEFAULT 1.0,
  report_sla_days INTEGER NOT NULL DEFAULT 0,
  auth_expires_at TEXT DEFAULT '',
  notes TEXT DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scope_rules(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  pattern TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'include' CHECK(kind IN ('include','exclude')),
  note TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS assets(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  kind TEXT NOT NULL DEFAULT 'host',
  value TEXT NOT NULL,
  source TEXT NOT NULL DEFAULT 'manual',
  method TEXT DEFAULT '',
  discovered_at TEXT NOT NULL,
  notes TEXT DEFAULT '',
  UNIQUE(program_id, kind, value)
);

CREATE TABLE IF NOT EXISTS endpoints(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  asset_id INTEGER,
  method TEXT NOT NULL DEFAULT 'GET',
  path TEXT NOT NULL,
  params TEXT DEFAULT '[]',
  source TEXT NOT NULL DEFAULT 'manual',
  discovered_at TEXT NOT NULL,
  notes TEXT DEFAULT '',
  UNIQUE(program_id, method, path)
);

CREATE TABLE IF NOT EXISTS findings(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  asset_id INTEGER,
  hypothesis_id INTEGER,
  title TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'other',
  cwe TEXT DEFAULT '',
  owasp TEXT DEFAULT '',
  source_tool TEXT DEFAULT '',
  source_version TEXT DEFAULT '',
  component TEXT DEFAULT '',
  location TEXT NOT NULL DEFAULT '',
  line INTEGER DEFAULT 0,
  severity TEXT NOT NULL DEFAULT 'MEDIUM',
  priority TEXT NOT NULL DEFAULT 'MEDIUM',
  confidence TEXT NOT NULL DEFAULT 'LOW',
  status TEXT NOT NULL DEFAULT 'NEW',
  evidence_refs TEXT DEFAULT '[]',
  reproduction_steps TEXT DEFAULT '',
  expected_result TEXT DEFAULT '',
  observed_result TEXT DEFAULT '',
  impact TEXT DEFAULT '',
  remediation TEXT DEFAULT '',
  reviewed_by_human INTEGER NOT NULL DEFAULT 0,
  duplicate_of INTEGER,
  limitations TEXT DEFAULT '',
  not_checked TEXT DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hypotheses(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
  finding_id INTEGER,
  title TEXT NOT NULL,
  category TEXT NOT NULL DEFAULT 'other',
  basis TEXT DEFAULT '',
  logic TEXT DEFAULT '',
  preconditions TEXT DEFAULT '',
  proposed_test TEXT DEFAULT '',
  risk TEXT DEFAULT '',
  authorization_needed TEXT DEFAULT '',
  expected_result TEXT DEFAULT '',
  refuting_result TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'DRAFT',
  confidence TEXT NOT NULL DEFAULT 'LOW',
  created_by TEXT NOT NULL DEFAULT 'template',
  reviewed_by_human INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id INTEGER,
  program_id INTEGER NOT NULL,
  kind TEXT NOT NULL DEFAULT 'note',
  path TEXT DEFAULT '',
  sha256 TEXT DEFAULT '',
  redacted_text TEXT DEFAULT '',
  tool TEXT DEFAULT '',
  tool_version TEXT DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id INTEGER NOT NULL,
  format TEXT NOT NULL DEFAULT 'md',
  path TEXT NOT NULL,
  approved_by_human INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS knowledge(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  tags TEXT DEFAULT '',
  cwe TEXT DEFAULT '',
  public INTEGER NOT NULL DEFAULT 1,
  program_id INTEGER,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL DEFAULT 'system',
  kind TEXT NOT NULL,
  message TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS runs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL,
  program_id INTEGER,
  started_at TEXT NOT NULL,
  finished_at TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'running',
  summary TEXT DEFAULT ''
);
"""


def connect(path: str | Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(path), timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA journal_mode=WAL")
    return con


def init_db(path: str | Path) -> None:
    con = connect(path)
    try:
        con.executescript(SCHEMA)
        con.execute("INSERT OR IGNORE INTO meta(key, value) VALUES('schema','1')")
        con.commit()
        from storage import migrations
        migrations.apply(con)
    finally:
        con.close()
    try:
        import os as _os
        _os.chmod(str(path), 0o600)     # DB is user-private
    except OSError:
        pass
