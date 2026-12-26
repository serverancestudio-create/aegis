"""Scheduler for recurring STATIC jobs only.

Active/network jobs are deliberately NOT schedulable: an active test always
requires fresh human approval in the moment it runs.
"""
from __future__ import annotations

import datetime as _dt

from security import audit_log
from storage import repositories as repo

ALLOWED_KINDS = ("quick_scan",)
_ISO = "%Y-%m-%dT%H:%M:%SZ"


def _now():
    return _dt.datetime.now(_dt.timezone.utc)


def _iso(dt) -> str:
    return dt.strftime(_ISO)


def _parse(s):
    try:
        return _dt.datetime.strptime(s or "", _ISO).replace(
            tzinfo=_dt.timezone.utc)
    except ValueError:
        return None


def add_schedule(kind: str, target: str, every_days: int = 7,
                 program_id=None):
    if kind not in ALLOWED_KINDS:
        return False, (f"kind '{kind}' is not schedulable (only static "
                       f"quick_scan; active network jobs require fresh "
                       f"human approval)")
    sid = repo.add_schedule(kind, target, every_days, program_id,
                            next_run=_iso(_now()))
    audit_log.log("schedule", f"schedule {sid}: {kind} {target} / "
                              f"every {every_days}d")
    return True, sid


def due_now():
    now = _now()
    out = []
    for s in repo.list_schedules():
        if not int(s["enabled"]):
            continue
        nr = _parse(s["next_run"])
        if nr is None or nr <= now:
            out.append(s)
    return out


def _default_executor(schedule: dict) -> dict:
    from core.orchestrator import run_quick_scan
    pid, summary, findings = run_quick_scan(schedule["target"])
    return {"added": summary["findings_added"],
            "merged": summary["findings_merged"],
            "new_findings": len(findings)}


def run_due(executor=None):
    executor = executor or _default_executor
    results = []
    from security import emergency
    if emergency.is_set():
        audit_log.log("schedule", "run_due skipped: emergency stop active")
        return results
    for s in due_now():
        if emergency.is_set():
            audit_log.log("schedule", "run_due halted: emergency stop active")
            break
        res = executor(s)
        now = _now()
        repo.update_schedule(
            s["id"], last_run=_iso(now),
            next_run=_iso(now + _dt.timedelta(days=int(s["every_days"]))))
        audit_log.log("schedule", f"schedule {s['id']} ran: {str(res)[:120]}")
        results.append({"schedule_id": s["id"], "result": res})
    return results
