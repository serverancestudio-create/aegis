"""Deduplication: scanner findings -> stored findings (merge duplicates)."""
from __future__ import annotations

from typing import Dict, List

from core.models import FAMILY_OWASP, SEVERITY_ORDER, Severity
from scanners.base import ScannerFinding
from storage import repositories as repo


def _severity_rank(sev: str) -> int:
    return SEVERITY_ORDER.get(Severity.parse(sev), 4)


def store_scan_findings(program_id: int, component: str,
                        items: List[ScannerFinding],
                        tool_versions: dict | None = None) -> Dict[str, int]:
    """Store scanner findings; merge duplicates by (program, location,
    category). Records the tool version on new findings.
    Returns {'added': n, 'merged': m}."""
    added = merged = 0
    for f in items:
        location = f"{f.file}:{f.line}" if f.line else f.file
        existing = repo.find_duplicate(program_id, location, f.family)
        if existing:
            tools = {t.strip() for t in (existing["source_tool"] or "").split(",")
                     if t.strip()}
            tools.add(f.tool)
            update = {"source_tool": ", ".join(sorted(tools))}
            if _severity_rank(f.severity.value) < _severity_rank(existing["severity"]):
                update["severity"] = f.severity.value
                update["priority"] = f.severity.value
            if (len(f.evidence) > 0
                    and len(f.evidence) > len(existing["observed_result"] or "")):
                update["observed_result"] = f.evidence
            repo.update_finding(existing["id"], **update)
            merged += 1
            continue
        repo.add_finding(
            program_id,
            title=f"{f.family}: {f.rule} at {location}",
            category=f.family, cwe=f.cwe or "", owasp=getattr(f, "owasp", "")
            or FAMILY_OWASP.get(f.family, ""),
            source_tool=f.tool,
            source_version=str((tool_versions or {}).get(f.tool, "") or ""),
            component=component,
            location=location, line=f.line,
            severity=f.severity.value, priority=f.severity.value,
            confidence=(f.confidence or "LOW").upper(),
            observed_result=f.evidence or "",
            impact="", remediation="",
            limitations="static analysis only; not reproduced on a live target",
            not_checked="")
        added += 1
    return {"added": added, "merged": merged}
