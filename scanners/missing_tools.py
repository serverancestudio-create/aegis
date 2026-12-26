"""Adapters for cppcheck / shellcheck / flawfinder (installed on this
machine) and osv-scanner (deliberately disabled: requires network).

Output formats verified against the live tools:
  cppcheck 2.22.0   --template=json
  shellcheck 0.11.0 -f json
  flawfinder 2.0.20 --csv  (File,Line,Column,DefaultLevel,Level,Category,Name,
                            Warning,Suggestion,Note,CWEs,Context,...,RuleId)
"""
from __future__ import annotations

import csv
import io
import json
import re
from typing import Optional, Tuple

from core.models import Severity
from scanners.base import (BaseScanner, ScannerFinding, ScannerRunResult,
                           run_subprocess, which, rel_path)
from scanners.families import family_of

_CPPCHECK_SEV = {"error": Severity.MEDIUM, "warning": Severity.LOW,
                 "style": Severity.INFO, "portability": Severity.LOW,
                 "performance": Severity.INFO, "information": Severity.INFO}
_SHELLCHECK_SEV = {"error": Severity.MEDIUM, "warning": Severity.LOW,
                   "info": Severity.INFO, "style": Severity.INFO}


def _flawfinder_sev(level: int) -> Severity:
    if level >= 4:
        return Severity.HIGH
    if level == 3:
        return Severity.MEDIUM
    if level == 2:
        return Severity.LOW
    return Severity.INFO


class CppcheckScanner(BaseScanner):
    name = "cppcheck"
    languages = ["c", "cpp"]
    timeout = 300.0

    def availability(self) -> Tuple[bool, str]:
        if which("cppcheck"):
            return True, "cppcheck"
        return False, "cppcheck is not installed (suggested: sudo apt install cppcheck)"

    def _scan(self, root: str, cancel, target: Optional[str]):
        # NOTE (verified live against cppcheck 2.22.0): `--template=json` is
        # NOT a builtin template (it prints the literal word "json").
        # Findings go to stderr; we use the documented placeholder template.
        tpl = "{file}|{line}|{severity}|{id}|{cwe}|{message}"
        cmd = ["cppcheck", "--enable=warning,style", "--inline-suppr",
               f"--template={tpl}", target or root]
        rc, out, err = run_subprocess(cmd, root, cancel, self.timeout)
        findings = []
        for line in (out + "\n" + err).splitlines():
            parts = line.split("|", 5)
            if len(parts) != 6:
                continue
            file_p, line_no, sev, rule, cwe, msg = parts
            rule = rule.strip()
            if not rule or not rule.replace("_", "").isalnum():
                continue
            try:
                ln = int(line_no)
            except ValueError:
                ln = 0
            cwe_s = f"CWE-{cwe.strip()}" if cwe.strip().isdigit() else ""
            findings.append(ScannerFinding(
                tool=self.name, rule=rule,
                family=family_of(rule, msg),
                file=rel_path(root, file_p.strip()),
                line=ln,
                severity=_CPPCHECK_SEV.get(sev.strip().lower(),
                                           Severity.INFO),
                cwe=cwe_s, confidence="MEDIUM",
                evidence=msg[:200], message=msg))
        if rc != 0 and not findings and not (out.strip() or err.strip()):
            return ScannerRunResult(status="FAILED", reason=f"cppcheck rc={rc}")
        return ScannerRunResult(findings=findings, status="CHECKED")


class ShellcheckScanner(BaseScanner):
    name = "shellcheck"
    languages = ["shell"]
    timeout = 240.0

    def availability(self) -> Tuple[bool, str]:
        if which("shellcheck"):
            return True, "shellcheck"
        return False, "shellcheck is not installed (suggested: sudo apt install shellcheck)"

    def _scan(self, root: str, cancel, target: Optional[str]):
        import os
        files = [target] if target else []
        if not target:
            for dp, dn, fn in os.walk(root):
                dn[:] = [d for d in dn if not d.startswith(".")]
                files += [os.path.join(dp, f) for f in fn
                          if f.endswith((".sh", ".bash"))]
        if not files:
            return ScannerRunResult(status="CHECKED",
                                    reason="no shell scripts found")
        cmd = ["shellcheck", "-f", "json", *files[:300]]
        rc, out, err = run_subprocess(cmd, root, cancel, self.timeout)
        if not out.strip():
            return ScannerRunResult(
                status="CHECKED" if rc == 0 else "FAILED",
                reason="" if rc == 0 else f"shellcheck rc={rc}")
        findings = []
        for r in json.loads(out):
            msg = r.get("message", "")
            findings.append(ScannerFinding(
                tool=self.name, rule=f"SC{r.get('code','')}",
                family=family_of("", msg),
                file=rel_path(root, r.get("file", "")),
                line=int(r.get("line") or 0),
                severity=_SHELLCHECK_SEV.get(
                    str(r.get("level", "")).lower(), Severity.INFO),
                confidence="MEDIUM",
                evidence=msg[:200], message=msg))
        return ScannerRunResult(findings=findings, status="CHECKED")


class FlawfinderScanner(BaseScanner):
    name = "flawfinder"
    languages = ["c", "cpp"]
    timeout = 300.0

    def availability(self) -> Tuple[bool, str]:
        if which("flawfinder"):
            return True, "flawfinder"
        return False, "flawfinder is not installed (suggested: sudo apt install flawfinder)"

    def _scan(self, root: str, cancel, target: Optional[str]):
        cmd = ["flawfinder", "--csv", "--minlevel=2", target or root]
        rc, out, err = run_subprocess(cmd, root, cancel, self.timeout)
        if not out.strip():
            return ScannerRunResult(
                status="CHECKED" if rc in (0, 1) else "FAILED",
                reason="" if rc in (0, 1) else err.strip()[:200])
        rows = list(csv.DictReader(io.StringIO(out)))
        findings = []
        for r in rows:
            try:
                level = int(float(r.get("Level") or 0))
            except ValueError:
                continue
            text = (r.get("Warning") or "").strip()
            cwe = ""
            m = re.search(r"CWE-\d+", r.get("CWEs") or "")
            if m:
                cwe = m.group(0)
            findings.append(ScannerFinding(
                tool=self.name, rule=r.get("RuleId") or f"FF-L{level}",
                family=family_of("", text),
                file=rel_path(root, r.get("File") or ""),
                line=int(float(r.get("Line") or 0)),
                severity=_flawfinder_sev(level),
                cwe=cwe, confidence="MEDIUM",
                evidence=text[:200], message=text))
        return ScannerRunResult(findings=findings, status="CHECKED")


class OsvScanner(BaseScanner):
    name = "osv-scanner"
    wants_manifests = True

    def availability(self) -> Tuple[bool, str]:
        return False, ("disabled: osv-scanner queries osv.dev over the network; "
                       "v1 keeps all dependency checks offline via trivy")

    def _scan(self, root, cancel, target):
        return ScannerRunResult(status="NOT_CHECKED",
                                reason="adapter disabled in v1")
