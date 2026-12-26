"""Taint-lite for Python (intra-file AST data-flow: source -> flow -> sink).

Sources: input(), sys.argv, Flask/Django-style request.* accessors, os.environ.
Sinks: SQL execute, shell (os.system / subprocess with shell=True),
eval/exec, open(), render_template_string.
Every finding carries the flow path (source line -> sink line).
This is a heuristic aid, not a sound data-flow engine.
"""
from __future__ import annotations

import ast
import os
from typing import Dict, List, Optional, Tuple

from core.models import Severity
from scanners.base import ScannerFinding

SRC_FUNCS = {"input", "raw_input"}
SINK_ATTR_CMDI = {"system", "popen"}
SINK_SUBPROC = {"run", "Popen", "call", "check_output", "check_call"}
REQ_ATTRS = {"args", "form", "values", "json", "cookies", "headers",
             "data", "files", "GET", "POST"}


def _is_request_source(node) -> bool:
    """True for request.args.get(...) / request.form[...] / request.json."""
    cur = node
    while isinstance(cur, ast.Call):
        cur = cur.func
    while isinstance(cur, ast.Attribute):
        if isinstance(cur.value, ast.Name) and cur.value.id == "request" \
                and cur.attr in REQ_ATTRS:
            return True
        cur = cur.value
    return False


class _FuncTaint:
    def __init__(self, rel: str):
        self.rel = rel
        self.tainted: Dict[str, Tuple[int, str]] = {}
        self.findings: List[ScannerFinding] = []

    def taint_of(self, node) -> Optional[Tuple[int, str]]:
        """(source_line, source_desc) if expression carries taint."""
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name) and f.id in SRC_FUNCS:
                return (node.lineno, f"{f.id}()")
            if _is_request_source(node):
                return (node.lineno, "request input")
            for a in list(node.args) + [k.value for k in node.keywords]:
                t = self.taint_of(a)
                if t:
                    return t
            return None
        if isinstance(node, ast.Name) and node.id in self.tainted:
            return self.tainted[node.id]
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute):
            v = node.value
            if isinstance(v.value, ast.Name) and v.value.id == "sys" \
                    and v.attr == "argv":
                return (node.lineno, "sys.argv")
        if isinstance(node, (ast.JoinedStr, ast.BinOp, ast.List, ast.Tuple,
                             ast.Attribute, ast.Subscript, ast.FormattedValue)):
            for child in ast.iter_child_nodes(node):
                t = self.taint_of(child)
                if t:
                    return t
        return None

    def check_sink(self, call: ast.Call) -> None:
        f = call.func
        args = list(call.args)
        shell_true = any(k.arg == "shell" and isinstance(k.value, ast.Constant)
                         and k.value.value is True for k in call.keywords)

        def add(family, sev, cwe, sink_name, origin):
            self.findings.append(ScannerFinding(
                tool="aegis-taint", rule=f"taint-{family}", family=family,
                file=self.rel, line=call.lineno, severity=sev, cwe=cwe,
                confidence="MEDIUM",
                evidence=(f"path: line {origin[0]} ({origin[1]}) -> "
                          f"line {call.lineno} ({sink_name})"),
                message=(f"Tainted data from {origin[1]} (line {origin[0]}) "
                         f"reaches {sink_name} at line {call.lineno}")))

        name = f.id if isinstance(f, ast.Name) else None
        attr = f.attr if isinstance(f, ast.Attribute) else None
        base = f.value.id if isinstance(f, ast.Attribute) and \
            isinstance(f.value, ast.Name) else None

        for a in args:
            origin = self.taint_of(a)
            if not origin:
                continue
            if attr in ("execute", "executemany"):
                add("sqli", Severity.HIGH, "CWE-89", f"{attr}()", origin)
            elif name == "open" and isinstance(
                    a, (ast.JoinedStr, ast.BinOp, ast.Name)):
                add("traversal", Severity.MEDIUM, "CWE-22", "open()", origin)
            elif attr in SINK_SUBPROC and (shell_true or isinstance(
                    a, (ast.JoinedStr, ast.BinOp))):
                add("cmdi", Severity.HIGH, "CWE-78",
                    f"subprocess.{attr}()", origin)
            elif attr == "render_template_string":
                add("ssti", Severity.HIGH, "CWE-1336",
                    "render_template_string()", origin)
        if name in ("eval", "exec"):
            for a in args:
                origin = self.taint_of(a)
                if origin:
                    add("rce", Severity.CRITICAL, "CWE-95", f"{name}()", origin)
        if attr in SINK_ATTR_CMDI and base == "os":
            for a in args:
                origin = self.taint_of(a)
                if origin:
                    add("cmdi", Severity.HIGH, "CWE-78", f"os.{attr}()", origin)

    def walk(self, node) -> None:
        for stmt in ast.walk(node):
            if isinstance(stmt, ast.Assign):
                origin = self.taint_of(stmt.value)
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        if origin:
                            self.tainted[tgt.id] = origin
                        else:
                            self.tainted.pop(tgt.id, None)
            elif isinstance(stmt, ast.AugAssign) and isinstance(stmt.target, ast.Name):
                if self.taint_of(stmt.value):
                    self.tainted.setdefault(stmt.target.id,
                                            self.taint_of(stmt.value))
            elif isinstance(stmt, ast.Call):
                self.check_sink(stmt)



def scan_source(src: str, rel: str) -> List[ScannerFinding]:
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return []
    out: List[ScannerFinding] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            ft = _FuncTaint(rel)
            ft.walk(node)
            out.extend(ft.findings)
    top = ast.Module(body=[n for n in tree.body
                           if not isinstance(n, (ast.FunctionDef,
                                                 ast.AsyncFunctionDef))],
                     type_ignores=[])
    ft = _FuncTaint(rel)
    ft.walk(top)
    out.extend(ft.findings)
    seen, dedup = set(), []
    for f in out:
        key = (f.file, f.rule, f.line)
        if key not in seen:
            seen.add(key)
            dedup.append(f)
    return dedup


def scan_root(root: str) -> List[ScannerFinding]:
    out: List[ScannerFinding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames
                             if d not in {".git", "node_modules", "venv",
                                          ".venv", "__pycache__", "dist",
                                          "build"})
        for fn in sorted(filenames):
            if not fn.endswith(".py") or fn.startswith("test_"):
                continue
            p = os.path.join(dirpath, fn)
            try:
                if os.path.getsize(p) > 400_000:
                    continue
                with open(p, encoding="utf-8", errors="ignore") as fh:
                    src = fh.read()
            except OSError:
                continue
            out.extend(scan_source(src, os.path.relpath(p, root)))
    return out
