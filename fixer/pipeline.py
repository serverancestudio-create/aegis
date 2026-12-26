"""Fix pipeline: deterministic fixes on a working copy + verification +
fixed-project.zip export. The original project/ZIP is never modified."""
from __future__ import annotations

import os
import zipfile
from typing import Dict, List, Tuple

from fixer import apply as fx
from fixer import verify as vf


def make_zip(src_root: str, zip_path: str) -> str:
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
        for dirpath, dirnames, filenames in os.walk(src_root):
            dirnames[:] = sorted(d for d in dirnames
                                 if d not in {".git", "__pycache__",
                                              "node_modules", ".venv",
                                              "venv"})
            for fn in sorted(filenames):
                p = os.path.join(dirpath, fn)
                z.write(p, os.path.relpath(p, src_root))
    return zip_path


def run_fixes(work_root: str, findings: List[dict],
              allow_tests: bool = True) -> Tuple[List[dict], str]:
    """Try deterministic fixes for each finding on `work_root`.
    Returns (results, combined_unified_diff)."""
    results: List[dict] = []
    diffs: List[str] = []
    for f in findings:
        loc = str(f.get("location") or "")
        rel = loc.rsplit(":", 1)[0] if ":" in loc else loc
        entry: Dict = {
            "finding_id": f.get("id"),
            "title": str(f.get("title") or "")[:140],
            "location": loc, "severity": str(f.get("severity") or ""),
            "status": "manual", "fixer": None, "notes": "",
        }
        abs_path = os.path.normpath(os.path.join(work_root, rel)) if rel else ""
        if not rel or not os.path.isfile(abs_path):
            entry["notes"] = "source file not available for auto-fix"
            results.append(entry)
            continue
        applied = fx.apply_fixer(work_root, f)
        if not applied:
            entry["notes"] = "no safe deterministic fixer matched"
            results.append(entry)
            continue
        entry["fixer"] = applied["fixer"]
        entry["diff"] = applied["diff"]
        ok_syn, syn_msg = vf.syntax_ok(abs_path)
        tests = {"ran": False, "ok": ok_syn, "detail": "tests skipped"}
        if ok_syn and allow_tests:
            tests = vf.run_tests(work_root)
        tool = str(f.get("source_tool") or "").split(",")[0].strip()
        target_line = int(f.get("line") or 0)
        baseline = vf.scan_file(work_root, rel, tool) if (ok_syn and tool) \
            else []
        after = vf.scan_file(work_root, rel, tool) if (ok_syn and tool) else []
        base_rules = {b["rule"] for b in baseline}
        still = [a for a in after if a["rule"] in base_rules
                 and abs(a["line"] - target_line) <= 2]
        new_rules = sorted({a["rule"] for a in after
                            if a["rule"] not in base_rules})
        rescan_ok = bool(tool and baseline)
        verified = bool(ok_syn and tests.get("ok")
                        and not still and not new_rules and rescan_ok)
        if verified:
            entry["status"] = "fixed-verified"
            entry["notes"] = "; ".join([syn_msg, tests["detail"],
                                        "rescan clean"])
            diffs.append(applied["diff"])
        else:
            with open(abs_path, "w", encoding="utf-8") as fh:
                fh.write(applied["old_src"])
            why = []
            if not ok_syn:
                why.append(syn_msg)
            if not tests.get("ok"):
                why.append(f"tests: {tests['detail']}")
            if still:
                why.append("finding still reported after rescan")
            if new_rules:
                why.append(f"rescan introduced: {new_rules}")
            if not rescan_ok:
                why.append("rescan unavailable")
            entry["notes"] = "rolled back: " + "; ".join(why)[:300]
        results.append(entry)
    return results, "".join(diffs)

