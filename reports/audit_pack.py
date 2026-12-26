"""Audit-pack writer for `aegis audit-zip`.

Outputs (all 0600 inside a 0700 output dir):
  report.md, report.html, findings.json, manifest.json,
  fixes.patch (when fixes were attempted), fixed-project.zip (when verified).
"""
from __future__ import annotations

import hashlib
import html as _html
import json
import os
from pathlib import Path

from ai.output_validator import AI_LABEL
from analysis.profiler import profile_markdown
from core import config
from core.config import APP_VERSION
from reports.quick import DISCLAIMER

FIX_NOTE = ("status `fixed-verified` means: syntax check passed AND project "
            "tests passed in the sandbox AND the rescan no longer reports "
            "the finding AND no new rule appeared. Anything else is rolled "
            "back and marked `manual`.")


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def build_markdown(zip_name: str, prof: dict, summary: dict, findings: list,
                   ai_summary: dict | None = None, fixes: list | None = None,
                   ) -> str:
    L = [f"# AEGIS Audit Report — `{zip_name}`", ""]
    L.append(f"- Generated: {config.utcnow()} · AEGIS v{APP_VERSION}")
    counts: dict = {}
    for f in findings:
        k = str(f.get("severity") or "?")
        counts[k] = counts.get(k, 0) + 1
    L.append("- Findings by severity: "
             + (", ".join(f"**{k}**: {v}" for k, v in sorted(counts.items()))
                or "none"))
    L.append("")
    L.append(profile_markdown(prof))
    L += ["## Tools", "", "| Tool | State | Findings | Notes |",
          "|---|---|---|---|"]
    for t in summary.get("tools", []):
        L.append(f"| {t.get('tool')} | {t.get('state')} | {t.get('count')} | "
                 f"{str(t.get('reason') or '').replace('|', '/')[:80]} |")
    L += ["", f"## Findings ({len(findings)})", ""]
    if not findings:
        L.append("No findings were produced by the tools that ran.")
    for f in findings:
        L.append(f"### #{f.get('id')} · {f.get('severity')} · "
                 f"{f.get('category')} — `{f.get('location')}`")
        L.append(f"- tool: {f.get('source_tool')} · cwe: "
                 f"{f.get('cwe') or '-'} · confidence: {f.get('confidence')}")
        L.append(f"- {str(f.get('title') or '')[:240]}")
        obs = f.get("observed_result")
        if obs:
            L += ["", "```", str(obs)[:400], "```"]
        L.append("")
    if fixes is not None:
        L += ["## Auto-fix results", "", FIX_NOTE, "",
              "| Finding | Severity | Location | Fixer | Status | Notes |",
              "|---|---|---|---|---|---|"]
        for r in fixes:
            L.append(f"| #{r.get('finding_id')} | {r.get('severity')} | "
                     f"`{r.get('location')}` | {r.get('fixer') or '-'} | "
                     f"**{r.get('status')}** | "
                     f"{str(r.get('notes') or '').replace('|', '/')[:120]} |")
        L.append("")
    L += ["## AI review", ""]
    if ai_summary:
        L.append(f"> **{AI_LABEL}** — overall confidence: "
                 f"{ai_summary.get('overall_confidence', 'low')}")
        L.append("")
        L.append(str(ai_summary.get("summary", "")))
        for n in ai_summary.get("findings", []) or []:
            L.append(f"- #{n.get('id')} ({n.get('confidence')}): "
                     f"{n.get('note')}")
    else:
        L.append("(AI summary was not requested — re-run with `--ai`)")
    L += ["", f"> **Disclaimer:** {DISCLAIMER}", ""]
    return "\n".join(L)


def write_pack(out_dir: str, zip_name: str, prof: dict, summary: dict,
               findings: list, ai_summary: dict | None = None,
               fixes: list | None = None, patch_text: str | None = None
               ) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(out, 0o700)
    except OSError:
        pass
    md = build_markdown(zip_name, prof, summary, findings, ai_summary, fixes)
    (out / "report.md").write_text(md, encoding="utf-8")
    esc = _html.escape
    (out / "report.html").write_text(
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>AEGIS audit — {esc(zip_name)}</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:960px;"
        "margin:2rem auto;padding:0 1rem;color:#1b1b1b}"
        "pre{background:#f5f5f5;padding:1rem;white-space:pre-wrap}"
        "</style></head><body><pre>" + esc(md) + "</pre></body></html>",
        encoding="utf-8")
    (out / "findings.json").write_text(json.dumps(
        {"zip": zip_name, "findings": findings, "fixes": fixes or []},
        indent=2, default=str), encoding="utf-8")
    if patch_text:
        (out / "fixes.patch").write_text(patch_text, encoding="utf-8")
    manifest = {
        "zip": zip_name, "aegis_version": APP_VERSION,
        "generated": config.utcnow(),
        "files": {p.name: _sha(p) for p in sorted(out.iterdir())
                  if p.is_file() and p.name != "manifest.json"},
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2),
                                       encoding="utf-8")
    for p in out.iterdir():
        if p.is_file():
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass
    return out
