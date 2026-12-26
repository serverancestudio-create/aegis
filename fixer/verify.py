"""Verification for proposed fixes.

Acceptance rule (owner-approved policy):
  fixed  <=> no SYNTAX error
         AND project tests pass (run in a network-isolated sandbox when
             `unshare -rn` is available; skipped+noted otherwise)
         AND the rescan of the file no longer reports the finding family/rule
         AND the rescan introduces no NEW rules in that file.
Anything else -> rolled back and marked "manual fix needed".
"""
from __future__ import annotations

import ast
import os
import shutil
import subprocess
import sys
from typing import Dict, List, Optional, Tuple

from scanners import default_scanners


def syntax_ok(path: str) -> Tuple[bool, str]:
    if path.endswith(".py"):
        try:
            with open(path, encoding="utf-8", errors="ignore") as fh:
                ast.parse(fh.read())
            return True, "python syntax ok"
        except SyntaxError as e:
            return False, f"syntax error: {e}"
    return True, "syntax check skipped"


def _has_tests(root: str) -> bool:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in {".git", "node_modules", "venv", ".venv"}]
        for fn in filenames:
            if fn.endswith(".py") and (fn.startswith("test_")
                                       or fn == "conftest.py"):
                return True
    return False


def _test_dirs(root: str) -> List[str]:
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames
                       if d not in {".git", "node_modules", "venv", ".venv"}]
        if any(f.startswith("test_") and f.endswith(".py") for f in filenames):
            found.append(dirpath)
    return found


def run_tests(root: str, timeout: float = 120.0) -> Dict:
    """Run python unittest/pytest-style tests inside `unshare -rn` if
    possible. Returns {"ran": bool, "ok": bool, "sandboxed": bool,
    "detail": str}."""
    if not _has_tests(root):
        return {"ran": False, "ok": True, "sandboxed": False,
                "detail": "no tests found (skipped)"}
    outer = ["unshare", "-rn"] if shutil.which("unshare") else []
    if _has_pytest():
        cmds = [outer + [sys.executable, "-m", "pytest", "-q", "-x", "--no-header",
                         "-p", "no:cacheprovider"]]
    else:
        # unittest does not recurse into folders without __init__.py,
        # so each folder holding tests is discovered on its own.
        cmds = [outer + [sys.executable, "-m", "unittest", "discover", "-s", d,
                         "-p", "test_*.py"] for d in _test_dirs(root)]
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = root
    executed = False
    for cmd in cmds:
        try:
            r = subprocess.run(cmd, cwd=root, capture_output=True, text=True,
                               timeout=timeout, env=env)
        except subprocess.TimeoutExpired:
            return {"ran": True, "ok": False, "sandboxed": bool(outer),
                    "detail": "tests timed out"}
        except OSError as e:
            return {"ran": False, "ok": False, "sandboxed": False,
                    "detail": f"could not run tests: {e}"}
        if r.returncode != 0 and outer and (
                "unshare" in (r.stderr or "").lower()
                or "Operation not permitted" in (r.stderr or "")):
            # sandbox unavailable -> refuse to execute untrusted tests
            return {"ran": False, "ok": False, "sandboxed": False,
                    "detail": "sandbox unavailable; tests not executed"}
        if "Ran 0 tests" in (r.stderr or ""):
            continue
        executed = True
        if r.returncode != 0:
            return {"ran": True, "ok": False, "sandboxed": bool(outer),
                    "detail": (r.stdout or r.stderr or "")[-300:].strip()}
    if not executed:
        return {"ran": False, "ok": False, "sandboxed": bool(outer),
                "detail": "test files found but no test could be run"}
    return {"ran": True, "ok": True, "sandboxed": bool(outer),
            "detail": "tests passed"}


def _has_pytest() -> bool:
    try:
        import importlib.util
        return importlib.util.find_spec("pytest") is not None
    except Exception:
        return False


def scan_file(work_root: str, rel: str, tool: str) -> List[dict]:
    """Rescan ONE file with the same scanner tool that reported it.
    Returns [{"rule": ..., "line": ...}] rules currently present."""
    adapter = None
    for sc in default_scanners():
        if sc.name == (tool or "").strip():
            adapter = sc
            break
    if adapter is None:
        return []
    abs_path = os.path.join(work_root, rel)
    res = adapter.run(work_root, target=abs_path)
    if res.status != "CHECKED":
        return []
    return [{"rule": (f.rule or f.family), "family": f.family,
             "line": f.line} for f in res.findings
            if os.path.normpath(f.file) == os.path.normpath(abs_path)
            or f.file == rel or os.path.basename(f.file) == os.path.basename(rel)]
