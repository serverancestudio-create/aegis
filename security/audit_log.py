"""Audit log helper — every meaningful action is recorded in SQLite.

Write failures are never silently swallowed. They are counted
and reported on stderr; `doctor` surfaces the counter.
"""
from __future__ import annotations

import sys

_FAILURES = 0


def failures() -> int:
    return _FAILURES


def reset_failures() -> None:
    global _FAILURES
    _FAILURES = 0


def log(kind: str, message: str, actor: str = "system") -> None:
    global _FAILURES
    try:
        from storage import repositories as repo
        repo.audit(kind, message, actor)
    except Exception as e:     # auditing must never crash a workflow…
        _FAILURES += 1
        try:                   # …but it must be visible
            print(f"[audit-failure #{_FAILURES}] {type(e).__name__}: {e}",
                  file=sys.stderr)
        except Exception:
            pass


def guard_audit(kind: str, message: str) -> None:
    log(kind, message, actor="guard")


def tail(limit: int = 100) -> list:
    from storage import repositories as repo
    return repo.audit_tail(limit)
