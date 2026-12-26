"""Gitleaks adapter (secrets detection, offline, always redacted)."""
from __future__ import annotations

import json
import os
import tempfile
from typing import Optional, Tuple

from core.models import Severity
from security.redaction import mask_secret
from scanners.base import (BaseScanner, ScannerFinding, ScannerRunResult,
                           run_subprocess, which, rel_path)
from scanners.families import apply_family_defaults, family_of


class GitleaksScanner(BaseScanner):
    name = "gitleaks"
    timeout = 240.0

    def availability(self) -> Tuple[bool, str]:
        if which("gitleaks"):
            return True, "gitleaks"
        return False, "gitleaks is not installed"

    def _scan(self, root: str, cancel, target: Optional[str]):
        fd, tmp = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            cmd = ["gitleaks", "detect", "--source", target or root,
                   "--no-git", "--report-format", "json",
                   "--report-path", tmp, "--exit-code", "0", "--redact"]
            rc, out, err = run_subprocess(cmd, root, cancel, self.timeout)
            try:
                with open(tmp, "r", encoding="utf-8", errors="replace") as fh:
                    raw = fh.read()
            except OSError:
                raw = ""
            if not raw.strip():
                if rc != 0:
                    return ScannerRunResult(
                        status="FAILED",
                        reason=f"gitleaks rc={rc}: {err.strip()[:200]}")
                return ScannerRunResult(status="CHECKED")
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as e:
                return ScannerRunResult(status="FAILED", reason=f"bad JSON: {e}")
            findings = []
            for r in data:
                rule = r.get("RuleID") or r.get("ruleID") or "gitleaks"
                secret = r.get("Secret") or r.get("secret") or ""
                f = ScannerFinding(
                    tool=self.name, rule=rule,
                    family=family_of(rule, "hardcoded secret", tool="gitleaks"),
                    file=rel_path(root, r.get("File") or r.get("file") or ""),
                    line=int(r.get("StartLine") or r.get("line") or 0),
                    severity=Severity.HIGH, cwe="CWE-798",
                    confidence="HIGH",
                    evidence=mask_secret(secret) if secret else "(redacted)",
                    message=f"Possible secret matched by rule {rule}")
                apply_family_defaults(f)
                findings.append(f)
            return ScannerRunResult(findings=findings, status="CHECKED")
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass
