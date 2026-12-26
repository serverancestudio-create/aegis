"""`aegis audit-zip` pipeline (Mode A).

ZIP -> safe extract -> profiler -> all static tools (+ taint-lite) ->
findings -> optional AI summary -> optional fix engine (working copy only,
sandbox-verified) -> report pack (report.md/html, findings.json, manifest).
"""
from __future__ import annotations

import os
import shutil
import tempfile

from analysis import profiler
from core import orchestrator
from reports import audit_pack
from security import audit_log
from security import safezip
from storage import repositories as repo


def run_audit_zip(zip_path: str, out_dir: str, use_ai: bool = False,
                  do_fix: bool = False, allow_exec_tests: bool = True,
                  progress=None) -> dict:
    zip_path = os.path.abspath(zip_path)
    if not os.path.isfile(zip_path):
        raise ValueError(f"zip file not found: {zip_path}")
    out_dir = os.path.abspath(out_dir)
    os.makedirs(out_dir, exist_ok=True)
    work = tempfile.mkdtemp(prefix="aegis-audit-")
    try:
        src = os.path.join(work, "project")
        os.makedirs(src)
        try:
            safezip.extract_safely(zip_path, src)
        except safezip.UnsafeZipError as e:
            raise ValueError(f"unsafe zip refused: {e}")
        zip_name = os.path.basename(zip_path)
        prof = profiler.profile(src)
        pid = repo.add_program(f"Audit: {zip_name}", platform="local")
        summary = orchestrator.run_source_scan(pid, src, progress=progress)
        findings = repo.list_findings(pid)
        ai_summary = None
        if use_ai:
            from ai import researcher
            res = researcher.summarize_scan(pid)
            if res.get("ok"):
                s = res.get("summary")
                ai_summary = s if isinstance(s, dict) else res
        fixes, patch = None, None
        if do_fix:
            from fixer import apply as fa
            from fixer import pipeline as fp
            wc = os.path.join(work, "fixed")
            fa.make_working_copy(src, wc)
            fixes, patch = fp.run_fixes(wc, findings,
                                        allow_tests=allow_exec_tests)
            if any(r.get("status") == "fixed-verified" for r in fixes):
                fp.make_zip(wc, os.path.join(out_dir, "fixed-project.zip"))
        out = audit_pack.write_pack(out_dir, zip_name, prof, summary,
                                    findings, ai_summary=ai_summary,
                                    fixes=fixes, patch_text=patch)
        audit_log.log("audit", f"audit-zip {zip_name}: {len(findings)} "
                               f"findings, fixes="
                               f"{sum(1 for r in fixes or [] if r.get('status') == 'fixed-verified')}"
                               f", out={out_dir}")
        return {"program_id": pid, "out_dir": str(out), "findings": findings,
                "summary": summary, "profile": prof, "fixes": fixes,
                "ai": ai_summary}
    finally:
        shutil.rmtree(work, ignore_errors=True)
