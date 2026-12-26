"""Trivy adapter (dependency scanning, offline DB mode)."""
from __future__ import annotations

import json
from typing import Optional, Tuple

from core.models import Severity
from scanners.base import (BaseScanner, ScannerFinding, ScannerRunResult,
                           run_subprocess, which, rel_path)
from scanners.families import apply_family_defaults, family_of


class TrivyScanner(BaseScanner):
    name = "trivy"
    wants_manifests = True
    timeout = 300.0

    def availability(self) -> Tuple[bool, str]:
        if which("trivy"):
            return True, "trivy"
        return False, "trivy is not installed"

    def _scan(self, root: str, cancel, target: Optional[str]):
        cmd = ["trivy", "fs", "--scanners", "vuln", "--format", "json",
               "--skip-db-update", "--offline-scan", "--timeout", "2m",
               "--quiet", target or root]
        rc, out, err = run_subprocess(cmd, root, cancel, self.timeout)
        if rc != 0 or not out.strip():
            reason = err.strip()[:250] or f"trivy rc={rc}"
            return ScannerRunResult(status="NOT_CHECKED",
                                    reason=reason + " [offline mode]")
        data = json.loads(out)
        findings = []
        for res in data.get("Results", []) or []:
            tf = res.get("Target", "")
            for v in res.get("Vulnerabilities") or []:
                cwes = v.get("CWE") or []
                cwe = str(cwes[0].get("ID", "")) if cwes and isinstance(cwes[0], dict) else ""
                if cwe and not cwe.upper().startswith("CWE"):
                    cwe = f"CWE-{cwe}"
                f = ScannerFinding(
                    tool=self.name, rule=v.get("VulnerabilityID", "CVE"),
                    family=family_of(v.get("VulnerabilityID", ""),
                                     f"vulnerable dependency {v.get('PkgName','')}"),
                    file=rel_path(root, tf), line=0,
                    severity=Severity.parse(v.get("Severity")),
                    cwe=cwe or "CWE-1395", confidence="HIGH",
                    evidence=(f"{v.get('PkgName','?')} "
                              f"{v.get('InstalledVersion','?')} "
                              f"(fixed in: {v.get('FixedVersion') or 'unknown'})"),
                    message=f"{v.get('VulnerabilityID','CVE')}: "
                            f"{(v.get('Title') or v.get('Description') or '')[:180]}")
                apply_family_defaults(f)
                findings.append(f)
        return ScannerRunResult(findings=findings, status="CHECKED")
