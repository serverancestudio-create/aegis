"""Semgrep adapter — bundled local ruleset only, no network, no metrics."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional, Tuple

from core.models import Severity
from scanners.base import (BaseScanner, ScannerFinding, ScannerRunResult,
                           run_subprocess, which, rel_path)
from scanners.families import apply_family_defaults, family_of

RULES_FILE = Path(__file__).resolve().parent / "rules" / "semgrep-local.yml"
_SEV = {"ERROR": Severity.HIGH, "WARNING": Severity.MEDIUM,
        "INFO": Severity.LOW, "": Severity.INFO}


class SemgrepScanner(BaseScanner):
    name = "semgrep"
    timeout = 420.0

    def availability(self) -> Tuple[bool, str]:
        if not which("semgrep"):
            return False, "semgrep is not installed"
        if not RULES_FILE.exists():
            return False, f"local ruleset missing: {RULES_FILE.name}"
        return True, "semgrep"

    def _scan(self, root: str, cancel, target: Optional[str]):
        cmd = ["semgrep", "scan", "--json", "--metrics=off", "--quiet",
               "--disable-version-check",
               "--config", str(RULES_FILE), "--timeout", "20",
               target or root]
        rc, out, err = run_subprocess(cmd, root, cancel, self.timeout)
        if not out.strip():
            return ScannerRunResult(status="FAILED",
                                    reason=f"semgrep rc={rc}: {err.strip()[:200]}")
        try:
            data = json.loads(out)
        except json.JSONDecodeError as e:
            return ScannerRunResult(status="FAILED", reason=f"bad JSON: {e}")
        findings = []
        for r in data.get("results", []):
            rule = str(r.get("check_id") or "").split(".")[-1]
            extra = r.get("extra", {}) or {}
            meta = extra.get("metadata", {}) or {}
            msg = extra.get("message", "")
            f = ScannerFinding(
                tool=self.name, rule=rule,
                family=family_of(rule, msg),
                file=rel_path(root, r.get("path", "")),
                line=int((r.get("start") or {}).get("line") or 0),
                severity=_SEV.get(str(extra.get("severity", "")).upper(),
                                  Severity.INFO),
                cwe=str(meta.get("cwe", "") or ""),
                confidence=str(meta.get("confidence", "") or "MEDIUM").upper(),
                evidence=(extra.get("lines") or "").strip()[:500],
                message=msg)
            apply_family_defaults(f)
            findings.append(f)
        return ScannerRunResult(findings=findings, status="CHECKED")
