"""Deterministic fixers + patch helpers.

Rules (applied ONLY to a working copy of the project, never the original):
  - `yaml.load(` without a `Loader=` argument  -> `yaml.safe_load(`
  - `debug=True` in the flagged proximity            -> `debug=False`
Everything else is reported as "manual fix needed" — no risky guesses.
"""
from __future__ import annotations

import difflib
import os
import shutil
from typing import Optional, Tuple

FIXERS = (
    ("yaml.load(", lambda s: s.replace("yaml.load(", "yaml.safe_load(")),
    ("debug=True", lambda s: s.replace("debug=True", "debug=False")),
)
WINDOW = 3


def make_working_copy(root: str, dst: str) -> str:
    shutil.copytree(root, dst, dirs_exist_ok=True, symlinks=False,
                    ignore=shutil.ignore_patterns(
                        ".git", "node_modules", "venv", ".venv", "__pycache__",
                        "dist", "build", "*.zip"))
    return dst


def _finding_file_line(finding: dict) -> Tuple[Optional[str], int]:
    loc = str(finding.get("location") or "")
    line = int(finding.get("line") or 0)
    f, _, ln = loc.rpartition(":")
    if f and ln.isdigit():
        return f, int(ln)
    return (loc or None), line


def apply_fixer(work_root: str, finding: dict) -> Optional[dict]:
    """Try a deterministic fix inside work_root. Returns
    {"path","diff","fixer","line"} or None when not safely fixable."""
    rel, line = _finding_file_line(finding)
    if not rel:
        return None
    abs_path = os.path.normpath(os.path.join(work_root, rel))
    if not abs_path.startswith(os.path.normpath(work_root)) \
            or not os.path.isfile(abs_path):
        return None
    try:
        with open(abs_path, encoding="utf-8", errors="ignore") as fh:
            old_src = fh.read()
    except OSError:
        return None
    lines = old_src.splitlines(keepends=True)
    center = max(0, (line or 1) - 1)
    lo, hi = max(0, center - WINDOW), min(len(lines), center + WINDOW + 1)
    changed, used = False, None
    for needle, fn in FIXERS:
        for i in range(lo, hi):
            if needle not in lines[i]:
                continue
            if needle == "yaml.load(" and "Loader=" in lines[i]:
                continue
            new_line = fn(lines[i])
            if new_line != lines[i]:
                lines[i] = new_line
                changed, used = True, needle
    if not changed:
        return None
    new_src = "".join(lines)
    with open(abs_path, "w", encoding="utf-8") as fh:
        fh.write(new_src)
    diff = "".join(difflib.unified_diff(
        old_src.splitlines(keepends=True), new_src.splitlines(keepends=True),
        fromfile="a/" + rel, tofile="b/" + rel))
    return {"path": rel, "diff": diff, "fixer": used, "line": line,
            "old_src": old_src}


def rollback(work_root: str, rel: str, original_src: str) -> None:
    with open(os.path.join(work_root, rel), "w", encoding="utf-8") as fh:
        fh.write(original_src)
