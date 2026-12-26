"""One-page quick-scan report (Markdown + HTML), DB-free helpers."""
from __future__ import annotations

import datetime as _dt
import html as _html

from ai.output_validator import AI_LABEL
from core import config
from core.config import APP_VERSION

DISCLAIMER = ("Static analysis only: the scanned code was never executed. "
              "Tools that did not run are listed as NOT CHECKED. This report "
              "does not prove the code is secure.")


def build_quick_markdown(component: str, summary: dict, findings: list,
                         ai: dict | None) -> str:
    L = [f"# AEGIS Quick Scan — {component}", ""]
    L.append(f"- Generated: {config.utcnow()} · AEGIS v{APP_VERSION}")
    L.append(f"- Component: `{component}` · files walked: {summary.get('files')}"
             f" · languages: {', '.join(summary.get('languages') or []) or 'none'}")
    L += ["", "## Tools", "", "| Tool | State | Findings | Notes |",
          "|---|---|---|---|"]
    for t in summary.get("tools", []):
        L.append(f"| {t['tool']} | {t['state']} | {t['count']} | "
                 f"{(t.get('reason') or '').replace('|', '/')} |")
    L += ["", f"## Findings ({len(findings)})", ""]
    if not findings:
        L.append("No findings were produced by the tools that ran.")
    for f in findings:
        L.append(f"### #{f['id']} · {f['severity']} · {f['category']} — "
                 f"`{f['location']}`")
        L.append(f"- tools: {f['source_tool']} · cwe: {f['cwe'] or '-'} · "
                 f"confidence: {f['confidence']}")
        L.append(f"- {f['title']}")
        if f.get("observed_result"):
            L += ["", "```", str(f["observed_result"])[:400], "```"]
        L.append("")
    L += ["## AI summary", ""]
    if ai:
        L.append(f"> **{AI_LABEL}** — overall confidence: "
                 f"{ai.get('overall_confidence', 'low')}")
        L.append("")
        L.append(ai.get("summary", ""))
        for n in ai.get("findings", []):
            L.append(f"- #{n['id']} ({n['confidence']}): {n['note']}")
    else:
        L.append("(AI summary was not requested for this run)")
    L += ["", f"> **Disclaimer:** {DISCLAIMER}", ""]
    return "\n".join(L)


def build_quick_html(component: str, summary: dict, findings: list,
                     ai: dict | None) -> str:
    md = build_quick_markdown(component, summary, findings, ai)
    esc = _html.escape
    h = ["<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
         f"<title>AEGIS Quick Scan — {esc(component)}</title>",
         "<style>body{font-family:system-ui,sans-serif;max-width:900px;"
         "margin:2rem auto;padding:0 1rem;color:#1b1b1b}"
         "pre{background:#f2f2f2;border:1px solid #ddd;padding:.5rem;"
         "overflow-x:auto}h1{font-size:1.3rem}h2{border-bottom:1px solid #ddd;"
         "padding-bottom:.2rem;margin-top:1.5rem}</style></head><body>"]
    in_pre = False
    buf = []
    for line in md.splitlines():
        if line.startswith("```"):
            if in_pre:
                h.append("<pre>" + esc("\n".join(buf)) + "</pre>")
                buf, in_pre = [], False
            else:
                in_pre = True
            continue
        if in_pre:
            buf.append(line)
            continue
        if line.startswith("# "):
            h.append(f"<h1>{esc(line[2:])}</h1>")
        elif line.startswith("## "):
            h.append(f"<h2>{esc(line[3:])}</h2>")
        elif line.startswith("> "):
            h.append(f"<blockquote>{esc(line[2:])}</blockquote>")
        elif line.startswith("|"):
            h.append(f"<p><code>{esc(line)}</code></p>")
        elif line.strip():
            h.append(f"<p>{esc(line)}</p>")
    h.append("</body></html>")
    return "\n".join(h)


def write_quick_report(component: str, summary: dict, findings: list,
                       ai: dict | None, fmt: str = "md") -> str:
    fmt = (fmt or "md").lower()
    if fmt == "md":
        content = build_quick_markdown(component, summary, findings, ai)
    else:
        fmt = "html"
        content = build_quick_html(component, summary, findings, ai)
    name = f"quick-{_dt.datetime.now().strftime('%Y%m%d-%H%M%S')}.{fmt}"
    path = config.reports_dir() / name
    path.write_text(content, encoding="utf-8")
    return str(path)
