"""Case & program overview: status board, stats, reminders (no auto-send)."""
from __future__ import annotations

import datetime as _dt
from typing import Any, Dict, List

from storage import repositories as repo


def program_overview(program_id: int) -> Dict[str, Any]:
    program = repo.get_program(program_id) or {}
    findings = repo.list_findings(program_id)
    by_status: Dict[str, int] = {}
    for f in findings:
        by_status[f["status"]] = by_status.get(f["status"], 0) + 1
    reminders: List[Dict[str, str]] = []
    sla = int(program.get("report_sla_days") or 0)
    if sla > 0:
        now = _dt.datetime.now(_dt.timezone.utc)
        for f in findings:
            if f["status"] == "SUBMITTED":
                try:
                    t = _dt.datetime.strptime(f["updated_at"],
                                              "%Y-%m-%dT%H:%M:%SZ").replace(
                        tzinfo=_dt.timezone.utc)
                except ValueError:
                    continue
                age = (now - t).days
                if age >= sla:
                    reminders.append({
                        "finding": f["id"], "title": f["title"],
                        "age_days": str(age),
                        "note": f"submitted {age} days ago (SLA {sla} days)"})
    submitted = by_status.get("SUBMITTED", 0)
    accepted = by_status.get("ACCEPTED", 0) + by_status.get("RESOLVED", 0)
    from validation.correlation import correlate
    return {
        "program": program,
        "total_findings": len(findings),
        "by_status": by_status,
        "reminders": reminders,
        "acceptance_rate": (round(accepted / submitted, 2) if submitted else None),
        "stats": repo.stats(program_id),
        "totals": repo.program_totals(program_id),
        "correlations": correlate(program_id),
    }


def global_stats() -> Dict[str, Any]:
    return repo.stats()
