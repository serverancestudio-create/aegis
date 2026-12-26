"""Global emergency stop: one switch that halts ALL active work.

Every outbound fetch checks `is_set()` before doing anything; the GUI and
CLI call `trigger()` to raise it. It is process-wide and audited.
"""
from __future__ import annotations

import threading

_event = threading.Event()


def trigger(reason: str = "") -> None:
    _event.set()
    try:
        from security import audit_log
        audit_log.log("emergency", f"EMERGENCY STOP triggered {reason}".strip(),
                      actor="user")
    except Exception:
        pass


def clear(actor: str = "user") -> None:
    _event.clear()
    try:
        from security import audit_log
        audit_log.log("emergency", "emergency stop cleared", actor=actor)
    except Exception:
        pass


def is_set() -> bool:
    return _event.is_set()


def event() -> threading.Event:
    return _event
