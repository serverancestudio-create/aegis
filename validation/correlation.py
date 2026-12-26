"""Correlation engine: deterministic cross-finding insights.

Pure logic over stored findings — no network, no execution, no AI.
"""
from __future__ import annotations

from typing import Dict, List

from security import audit_log
from storage import repositories as repo

_INJECTION = {"rce", "cmdi", "deserialization", "sqli"}


def correlate(program_id: int) -> List[Dict]:
    findings = repo.list_findings(program_id)
    by_file: Dict[str, List[dict]] = {}
    for f in findings:
        by_file.setdefault((f["location"] or "").split(":")[0], []).append(f)
    insights: List[Dict] = []
    for file, fs in sorted(by_file.items()):
        cats = {x["category"] for x in fs}
        if "secret" in cats and "crypto" in cats:
            ids = [x["id"] for x in fs if x["category"] in ("secret", "crypto")]
            insights.append({
                "rule": "credential-handling",
                "title": f"Credential-handling weaknesses in {file}",
                "detail": "Hardcoded secret(s) and weak cryptography in the same "
                          "file: rotate the credential and replace the weak "
                          "primitives before reporting.",
                "finding_ids": sorted(ids)})
        inj = cats & _INJECTION
        if len(inj) >= 2:
            ids = [x["id"] for x in fs if x["category"] in _INJECTION]
            insights.append({
                "rule": "injection-cluster",
                "title": f"Multiple injection-class sinks in {file} "
                         f"({', '.join(sorted(inj))})",
                "detail": "Several injection-family findings share one file; "
                          "review data flow to the sinks together.",
                "finding_ids": sorted(ids)})
        if len(fs) >= 3:
            insights.append({
                "rule": "hotspot",
                "title": f"Hotspot: {file} ({len(fs)} findings)",
                "detail": "This file concentrates several findings; review it "
                          "first.",
                "finding_ids": sorted(x["id"] for x in fs)})
    audit_log.log("correlation", f"program={program_id}: {len(insights)} "
                                 "insight(s)")
    return insights
