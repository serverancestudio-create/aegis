"""Versioned SQLite migrations (tracked in meta.schema)."""
from __future__ import annotations

# Each migration is a list of ("column", table, column, ddl) or ("sql", ddl)
MIGRATIONS = {
    2: [
        # findings: CVSS + submission/case tracking
        ("column", "findings", "cvss_vector", "TEXT DEFAULT ''"),
        ("column", "findings", "cvss_score", "REAL"),
        ("column", "findings", "submitted_at", "TEXT DEFAULT ''"),
        ("column", "findings", "responded_at", "TEXT DEFAULT ''"),
        ("column", "findings", "bounty_amount", "REAL"),
        ("column", "findings", "currency", "TEXT DEFAULT ''"),
        ("column", "findings", "time_spent_minutes", "INTEGER DEFAULT 0"),
        # programs: structured policy fields
        ("column", "programs", "allowed_tests", "TEXT DEFAULT ''"),
        ("column", "programs", "forbidden_tests", "TEXT DEFAULT ''"),
        ("column", "programs", "requires_account", "INTEGER DEFAULT 0"),
        ("column", "programs", "data_restrictions", "TEXT DEFAULT ''"),
        ("column", "programs", "disclosure_rules", "TEXT DEFAULT ''"),
        # test-account metadata (NO passwords are ever stored)
        ("sql", """CREATE TABLE IF NOT EXISTS test_accounts(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
            label TEXT NOT NULL, role TEXT DEFAULT '',
            username TEXT DEFAULT '', notes TEXT DEFAULT '',
            created_at TEXT NOT NULL)"""),
        # scheduler
        ("sql", """CREATE TABLE IF NOT EXISTS schedules(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            kind TEXT NOT NULL DEFAULT 'quick_scan',
            program_id INTEGER, target TEXT NOT NULL,
            every_days INTEGER NOT NULL DEFAULT 7,
            enabled INTEGER NOT NULL DEFAULT 1,
            last_run TEXT DEFAULT '', next_run TEXT DEFAULT '',
            created_at TEXT NOT NULL)"""),
    ],
}


def _has_column(con, table: str, col: str) -> bool:
    return any(r[1] == col for r in con.execute(f"PRAGMA table_info({table})"))


def apply(con) -> int:
    """Apply pending migrations. Returns the resulting schema version."""
    row = con.execute("SELECT value FROM meta WHERE key='schema'").fetchone()
    cur = int(row[0]) if row else 1
    for ver in sorted(MIGRATIONS):
        if ver <= cur:
            continue
        for kind, *parts in MIGRATIONS[ver]:
            if kind == "column":
                table, name, ddl = parts
                if not _has_column(con, table, name):
                    con.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")
            elif kind == "sql":
                con.execute(parts[0])
        con.execute("INSERT OR REPLACE INTO meta(key, value) VALUES('schema', ?)",
                    (str(ver),))
        cur = ver
    con.commit()
    return cur


def schema_version(con) -> int:
    row = con.execute("SELECT value FROM meta WHERE key='schema'").fetchone()
    return int(row[0]) if row else 0
