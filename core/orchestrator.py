"""High-level workflows: source scan, tool doctor."""
from __future__ import annotations

import json
import os
import shutil
import tempfile
import time

from core import filetypes
from core.events import EventBus
from core.task_queue import TaskQueue
from security import audit_log
from security.safezip import UnsafeZipError, extract_safely
from scanners import default_scanners
from scanners.versions import version_map
from storage import repositories as repo
from validation.deduplication import store_scan_findings


def doctor_tools():
    out = []
    for sc in default_scanners():
        ok, why = sc.availability()
        out.append({"tool": sc.name, "available": bool(ok), "detail": why})
    return out


def run_source_scan(program_id, path: str, cancel=None, progress=None,
                    event_bus=None):
    """Static source scan of a folder, zip OR single file. NEVER executes
    scanned code. Findings are stored (deduplicated) with the tool version.

    Runs every scanner through the cancellable TaskQueue and broadcasts
    lifecycle events on the EventBus (scan.start / tool.progress /
    tool.done / scan.end).
    """
    progress = progress or (lambda *_: None)
    cleanup = None
    single = None
    if os.path.isfile(path) and path.lower().endswith(".zip"):
        cleanup = tempfile.mkdtemp(prefix="aegis-unzip-")
        try:
            extract_safely(path, cleanup)
        except UnsafeZipError:
            shutil.rmtree(cleanup, ignore_errors=True)
            raise
        root = cleanup
    elif os.path.isfile(path):
        # single file: scan it inside a private temp root
        cleanup = tempfile.mkdtemp(prefix="aegis-onefile-")
        shutil.copy2(path, os.path.join(cleanup, os.path.basename(path)))
        root = cleanup
        single = os.path.basename(path)
    elif os.path.isdir(path):
        root = os.path.realpath(path)
    else:
        raise ValueError("path must be a folder, a .zip archive or a file")
    component = single or os.path.basename(root.rstrip("/"))
    run_id = repo.start_run("source_scan", program_id)
    try:
        langs, manifests, nfiles = filetypes.detect(root)
        versions = version_map()
        bus = event_bus or EventBus()
        queue = TaskQueue(progress=lambda name, state: (
            progress(name, state),
            bus.emit("tool.progress", {"tool": name, "state": state})))
        if cancel is not None:
            queue.cancel_event = cancel

        def make_task(sc):
            def task(cev):
                if sc.languages and not (set(sc.languages) & langs):
                    return {"tool": sc.name, "state": "NOT_CHECKED",
                            "reason": "no "
                            f"{'/'.join(sc.languages)} sources found",
                            "count": 0}
                if sc.wants_manifests and not manifests:
                    return {"tool": sc.name, "state": "NOT_CHECKED",
                            "reason": "no dependency manifests found",
                            "count": 0}
                res = sc.run(root, cev)
                entry = {"tool": sc.name, "state": res.status,
                         "reason": res.reason, "count": len(res.findings),
                         "duration_s": round(res.duration_s, 2),
                         "version": versions.get(sc.name, "")}
                if res.status == "CHECKED" and res.findings and program_id:
                    entry["_store"] = store_scan_findings(
                        program_id, component, res.findings,
                        tool_versions=versions)
                return entry
            return task

        bus.emit("scan.start", {"component": component,
                                "program_id": program_id})
        tools_summary, added, merged = [], 0, 0
        for sc in default_scanners():
            queue.add(sc.name, make_task(sc))
        for name, st, res in queue.run():
            if st == "done" and isinstance(res, dict):
                d = res.pop("_store", None)
                if d:
                    added += d["added"]
                    merged += d["merged"]
                tools_summary.append(res)
                bus.emit("tool.done", res)
            elif st == "cancelled":
                tools_summary.append({"tool": name, "state": "CANCELLED",
                                      "reason": "scan cancelled", "count": 0})
            else:
                tools_summary.append({"tool": name, "state": "FAILED",
                                      "reason": str(res), "count": 0})
        # taint-lite pseudo-scanner (Python AST, source->sink paths)
        t0 = time.monotonic()
        try:
            from analysis import taint as _taint
            tf = _taint.scan_root(root)
            d = store_scan_findings(program_id, component, tf,
                                    tool_versions={"aegis-taint": "1.0"}) \
                if (tf and program_id) else {"added": 0, "merged": 0}
            added += d["added"]
            merged += d["merged"]
            tools_summary.append({
                "tool": "aegis-taint", "state": "CHECKED", "reason": "",
                "count": len(tf), "version": "1.0",
                "duration_s": round(time.monotonic() - t0, 2)})
        except Exception as e:
            tools_summary.append({
                "tool": "aegis-taint", "state": "FAILED", "count": 0,
                "reason": f"{type(e).__name__}: {e}"[:200]})
        summary = {"component": component, "files": nfiles,
                   "languages": sorted(langs), "manifests": manifests,
                   "tools": tools_summary, "findings_added": added,
                   "findings_merged": merged}
        repo.finish_run(run_id, "done", json.dumps(summary)[:800])
        audit_log.log("scan", f"source scan '{component}' program={program_id} "
                              f"+{added} findings, {merged} merged")
        bus.emit("scan.end", {"component": component, "added": added,
                              "merged": merged})
        return summary
    finally:
        if cleanup:
            shutil.rmtree(cleanup, ignore_errors=True)


QUICK_PROGRAM_NAME = "Quick Checks"


def quick_program_id() -> int:
    """Single reusable program for one-page quick checks (static only)."""
    for p in repo.list_programs():
        if p["name"] == QUICK_PROGRAM_NAME:
            return p["id"]
    return repo.add_program(QUICK_PROGRAM_NAME, platform="local")


def run_quick_scan(path: str, cancel=None, progress=None):
    """The one-page workflow: run every static tool, then return only the
    findings created by THIS run. Returns (program_id, summary, findings)."""
    pid = quick_program_id()
    before = max((f["id"] for f in repo.list_findings(pid)), default=0)
    summary = run_source_scan(pid, path, cancel=cancel, progress=progress)
    new_findings = [f for f in repo.list_findings(pid) if f["id"] > before]
    return pid, summary, new_findings
