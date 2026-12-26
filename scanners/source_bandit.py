"""Bandit adapter (Python static analysis, fully offline)."""
from __future__ import annotations

import json
from typing import Optional, Tuple

from core.models import Severity
from scanners.base import (BaseScanner, ScannerFinding, ScannerRunResult,
                           run_subprocess, which, rel_path)
from scanners.families import apply_family_defaults, family_of


class BanditScanner(BaseScanner):
    name = "bandit"
    languages = ["python"]
    timeout = 180.0

    def availability(self) -> Tuple[bool, str]:
        if which("bandit"):
            return True, "bandit"
        return False, "bandit is not installed"

    def _scan(self, root: str, cancel, target: Optional[str]):
        cmd = ["bandit", "-q", "-f", "json", "-r", target or root]
        rc, out, err = run_subprocess(cmd, root, cancel, self.timeout)
        if rc not in (0, 1) or not out.strip():
            return ScannerRunResult(status="FAILED",
                                    reason=f"bandit rc={rc}: {err.strip()[:200]}")
        data = json.loads(out)
        findings = []
        for r in data.get("results", []):
            rule = r.get("test_id", "")
            msg = r.get("issue_text", "")
            cwe = ""
            cwe_obj = r.get("issue_cwe") or {}
            if cwe_obj.get("id"):
                cwe = f"CWE-{cwe_obj['id']}"
            f = ScannerFinding(
                tool=self.name, rule=rule,
                family=family_of(rule, msg, tool="bandit"),
                file=rel_path(root, r.get("filename", "")),
                line=int(r.get("line_number") or 0),
                severity=Severity.parse(r.get("issue_severity")),
                cwe=cwe,
                confidence=(r.get("issue_confidence") or "").capitalize(),
                evidence=(r.get("code") or "").strip()[:500],
                message=msg)
            apply_family_defaults(f)
            findings.append(f)
        return ScannerRunResult(findings=findings, status="CHECKED")
