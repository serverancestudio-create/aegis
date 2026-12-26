"""Automatic test planner (Phase 2).

Decides WHICH tests apply to the given input and records the reason for
every decision (so reports show what ran, what was skipped and why):

  code (folder / file / ZIP) -> profiler -> applicable static tools
  web URL                    -> scope/authorization checked, light|deep plan
"""
from __future__ import annotations

import os
import re

from analysis import profiler as _profiler
from core import toolchain

URL_RE = re.compile(r"^https?://", re.I)
_CODE_LANGS_MULTI = {"Python", "JavaScript", "TypeScript", "PHP", "Ruby",
                     "Go", "Java"}


def classify_source(source: str) -> dict:
    """-> {"mode": "code"|"web", "kind": ..., "source": ...}"""
    s = (source or "").strip()
    if URL_RE.match(s):
        return {"mode": "web", "kind": "url", "source": s}
    p = os.path.abspath(s)
    if os.path.isdir(p):
        return {"mode": "code", "kind": "dir", "source": p}
    if os.path.isfile(p) and p.lower().endswith(".zip"):
        return {"mode": "code", "kind": "zip", "source": p}
    if os.path.isfile(p):
        return {"mode": "code", "kind": "file", "source": p}
    raise ValueError(f"مسیر یا آدرس معتبر نیست: {source}")


def detect_iac(root: str) -> list:
    """Find Dockerfile / compose / Terraform / Kubernetes / CFN files."""
    hits = []
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in {
            ".git", "node_modules", "venv", ".venv", "__pycache__",
            "dist", "build"})
        for fn in sorted(fns):
            low = fn.lower()
            p = os.path.join(dp, fn)
            if (fn == "Dockerfile" or low.startswith("docker-compose")
                    or low.endswith(".tf") or low in ("chart.yaml",
                                                       "kustomization.yaml")
                    or low.endswith(".template")):
                hits.append(p)
            elif low.endswith((".yaml", ".yml")):
                try:
                    with open(p, "rb") as fh:
                        head = fh.read(2048)
                    if b"apiVersion:" in head and b"kind:" in head:
                        hits.append(p)
                except OSError:
                    pass
            if len(hits) >= 30:
                return hits
    return hits


# ---------- code plan ------------------------------------------------------

LIGHT_SKIP = {"trufflehog", "bearer", "syft"}


def plan_code(profile: dict, iac_files: list, online: bool = False,
              deep: bool = True):
    """Return (decisions, external_tools_to_run)."""
    langs = set(profile.get("languages") or {})
    has_manifests = bool(profile.get("manifests"))
    D = []

    def dec(tool, run, why):
        D.append({"tool": tool, "run": bool(run), "reason": why})

    dec("semgrep", True, "قوانین محلی برای همهٔ زبان‌ها (AEGIS)")
    dec("bandit", "Python" in langs, "کد پایتون شناسایی شد (AEGIS)")
    dec("gitleaks", True, "کشف اسرار در همهٔ پروژه‌ها (AEGIS)")
    dec("cppcheck", bool(langs & {"C", "C++", "C/C++"}), "فایل‌های C/C++ شناسایی شد (AEGIS)")
    dec("flawfinder", bool(langs & {"C", "C++", "C/C++"}), "فایل‌های C/C++ شناسایی شد (AEGIS)")
    dec("shellcheck", "Shell" in langs, "اسکریپت‌های Shell شناسایی شد (AEGIS)")
    dec("aegis-taint", "Python" in langs, "تحلیل جریان دادهٔ پایتون (AEGIS)")
    dec("ruff", "Python" in langs, "پایتون: لینت امنیتی/کیفیت")
    dec("gosec", "Go" in langs, "کد Go شناسایی شد")
    dec("brakeman", bool(langs & {"Ruby"}) or ("Gemfile" in (profile.get("manifests") or [])), "پروژهٔ Ruby/Rails شناسایی شد")
    dec("bearer", bool(langs & _CODE_LANGS_MULTI), "تحلیل جریان داده/حریم خصوصی چندزبانه")
    dec("detect-secrets", True, "کشف اسرار هاردکد در همهٔ پروژه‌ها")
    dec("trufflehog", True, "کشف اسرار در فایل‌سیستم (بدون تأیید آنلاین)")
    dec("syft", has_manifests, "manifest وابستگی یافت شد → تولید SBOM")
    dec("osv-scanner", has_manifests, ("manifest یافت شد؛ OSV نیازمند --online است" if not online else "manifest یافت شد؛ OSV آنلاین"))
    dec("checkov", bool(iac_files), f"فایل IaC شناسایی شد ({len(iac_files)} مورد)")
    dec("kics", bool(iac_files), f"فایل IaC شناسایی شد ({len(iac_files)} مورد)")
    cql_langs = {"Python", "JavaScript", "TypeScript", "Go", "Java", "C",
                 "C++", "C/C++", "C#", "Ruby"}
    if deep and online and (langs & cql_langs):
        dec("codeql", True, "حالت deep+online: CodeQL با دانلود پک کوئری")
    elif deep and (langs & cql_langs):
        dec("codeql", False, "برای تحلیل CodeQL دانلود پک کوئری لازم است (--online)")
    else:
        dec("codeql", False, "نیازمند --deep و --online")
    dec("kubescape", False, "فقط برای مانیفست‌های Kubernetes با کنترل‌های آنلاین")
    dec("kube-bench", False, "فقط روی نود Kubernetes در حال اجرا معنا دارد")
    if not deep:
        for d in D:
            if d["tool"] in LIGHT_SKIP and d["run"]:
                d["run"] = False
                d["reason"] = "در حالت light اجرا نمی‌شود (کند؛ نیازمند deep)"
    run = [d["tool"] for d in D if d["run"] and d["tool"] in EXTERNAL_SET]
    return D, run


EXTERNAL_SET = {"ruff", "gosec", "brakeman", "bearer", "detect-secrets",
                "trufflehog", "syft", "osv-scanner", "checkov", "kics",
                "codeql"}


def run_code_plan(root: str, profile: dict, online: bool = False,
                  cancel=None, progress=None, level: str = "deep"):
    progress = progress or (lambda *_: None)
    iac = detect_iac(root)
    decisions, to_run = plan_code(profile, iac, online=online,
                                  deep=(level != "light"))
    per_tool = []
    for name in to_run:
        if cancel is not None and cancel.is_set():
            per_tool.append({"tool": name, "version": "", "state": "CANCELLED",
                             "reason": "cancelled by user", "findings": []})
            continue
        progress(f"{name}: در حال اجرا…")
        res = toolchain.run_external(
            name, root, online=online, cancel=cancel,
            langs=list(profile.get("languages") or []) if name == "codeql" else None)
        per_tool.append(res)
        progress(f"{name}: {res['state']} — {len(res['findings'])} یافته")
    return decisions, per_tool
