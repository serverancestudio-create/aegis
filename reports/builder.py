"""Report Builder — strictly DB-driven (no fabricated facts).

Every report carries the 14 required sections + disclaimer and notes what
was NOT checked. Output: Markdown, HTML, JSON. Never auto-submitted.
"""
from __future__ import annotations

import datetime as _dt
import html as _html
import json
from typing import Any, Dict, List

from core import config
from core.config import APP_VERSION
from storage import repositories as repo

DISCLAIMER = ("This report describes what was observed and checked. Unchecked "
              "areas are listed explicitly. Nothing here proves the absence of "
              "other vulnerabilities, and no impact is claimed beyond the recorded "
              "evidence.")


def _evidence_lines(evid: List[dict]) -> List[str]:
    out = []
    for e in evid:
        out.append(f"[evidence #{e['id']} · {e['kind']} · {e['created_at']}]"
                   + (f" sha256={e['sha256']}" if e.get("sha256") else ""))
        if e.get("redacted_text"):
            out.append("```")
            out.append(e["redacted_text"][:1200])
            out.append("```")
    return out


def build_markdown(f: dict, program: dict, evid: List[dict]) -> str:
    L = []
    sev = f.get("severity", "?")
    L.append(f"# {f['title']}")
    L.append("")
    L.append("## 1. Title")
    L.append(f"{f['title']} — `{f.get('location') or '(no location)'}`")
    L.append("")
    L.append("## 2. Summary")
    L.append(f"Category **{f.get('category')}** · severity (suggested) **{sev}** · "
             f"status **{f.get('status')}** · confidence **{f.get('confidence')}**. "
             f"Source tool(s): {f.get('source_tool') or '(manual)'}.")
    L.append("")
    L.append("## 3. Program & Asset")
    L.append(f"- Program: {program.get('name')} ({program.get('platform') or 'platform not recorded'})")
    L.append(f"- Policy: {program.get('policy_url') or '(not recorded)'}")
    L.append(f"- Component/Asset: {f.get('component') or '(not recorded)'} — `{f.get('location')}`")
    L.append("")
    L.append("## 4. Type & Category")
    L.append(f"- Category: {f.get('category')} · CWE: {f.get('cwe') or '(none)'}"
             f" · OWASP: {f.get('owasp') or '(none)'}")
    L.append("")
    L.append("## 5. Severity & Justification")
    L.append(f"Suggested severity: **{sev}** (priority {f.get('priority')}). "
             "Severity comes from the finding's recorded evidence and category — "
             "it is a suggestion for the triager, subject to program rules.")
    if f.get("cvss_vector"):
        L.append(f"- CVSS: **{f.get('cvss_score')}** (`{f.get('cvss_vector')}`) "
                 "— auxiliary score only; program rules take precedence.")
    if f.get("submitted_at"):
        L.append(f"- Submitted: {f.get('submitted_at')} · response: "
                 f"{f.get('responded_at') or '(not recorded)'} · bounty: "
                 f"{f.get('bounty_amount') if f.get('bounty_amount') is not None else '(not recorded)'}"
                 f" {f.get('currency') or ''}")
    L.append("")
    L.append("## 6. Preconditions")
    if f.get("hypothesis_id"):
        L.append(f"(see linked hypothesis #{f['hypothesis_id']} for preconditions)")
    else:
        L.append("(not recorded — to be completed by the researcher)")
    L.append("")
    L.append("## 7. Safe Reproduction Steps")
    L.append(f.get("reproduction_steps") or "(not recorded — do not guess steps)")
    L.append("")
    L.append("## 8. Expected Result")
    L.append(f.get("expected_result") or "(not recorded)")
    L.append("")
    L.append("## 9. Actual Result (observed)")
    L.append(f.get("observed_result") or "(not recorded)")
    L.append("")
    L.append("## 10. Security Impact")
    L.append(f.get("impact") or "(not recorded — impact is not assumed)")
    L.append("")
    L.append("## 11. Minimal Evidence")
    L.extend(_evidence_lines(evid) or ["(no evidence attached yet)"])
    L.append("")
    L.append("## 12. Check Limitations / Not Checked")
    L.append(f"- Limitations: {f.get('limitations') or '(not recorded)'}")
    L.append(f"- Not checked: {f.get('not_checked') or '(not recorded)'}")
    L.append("- Human review: " + ("YES" if f.get("reviewed_by_human") else
                                   "NO — not yet reviewed by a human"))
    L.append("")
    L.append("## 13. Suggested Remediation")
    L.append(f.get("remediation") or "(not recorded)")
    L.append("")
    L.append("## 14. Versions & Tools")
    L.append(f"- AEGIS v{APP_VERSION} · generated {config.utcnow()}")
    L.append(f"- Tool: {f.get('source_tool') or '(manual)'} "
             f"{('v' + f['source_version']) if f.get('source_version') else ''}")
    L.append("")
    L.append(f"> **Disclaimer:** {DISCLAIMER}")
    L.append("")
    return "\n".join(L)


def build_json(f: dict, program: dict, evid: List[dict]) -> str:
    payload = {
        "generator": f"AEGIS v{APP_VERSION}",
        "generated_at": config.utcnow(),
        "program": {"id": program.get("id"), "name": program.get("name"),
                    "platform": program.get("platform")},
        "finding": {k: f.get(k) for k in (
            "id", "title", "category", "cwe", "owasp", "source_tool",
            "component", "location", "line", "severity", "priority",
            "confidence", "status", "reproduction_steps", "expected_result",
            "observed_result", "impact", "remediation", "limitations",
            "not_checked", "reviewed_by_human", "created_at", "updated_at")},
        "evidence": [{"id": e["id"], "kind": e["kind"],
                      "sha256": e.get("sha256", ""),
                      "redacted_text": e.get("redacted_text", "")[:2000]}
                     for e in evid],
        "disclaimer": DISCLAIMER,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2)


def build_html(f: dict, program: dict, evid: List[dict]) -> str:
    md = build_markdown(f, program, evid)
    esc = _html.escape
    h = ["<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
         f"<title>{esc(f['title'])}</title>",
         "<style>body{font-family:system-ui,sans-serif;max-width:860px;"
         "margin:2rem auto;padding:0 1rem;color:#1b1b1b}"
         "pre{background:#f2f2f2;border:1px solid #ddd;padding:.6rem;"
         "overflow-x:auto}h1{font-size:1.35rem}"
         "h2{border-bottom:1px solid #ddd;padding-bottom:.25rem;"
         "margin-top:1.6rem;font-size:1.05rem}</style></head><body>"]
    for block in md.split("\n\n"):
        b = block.strip()
        if not b:
            continue
        if b.startswith("# "):
            h.append(f"<h1>{esc(b[2:])}</h1>")
        elif b.startswith("## "):
            h.append(f"<h2>{esc(b[3:])}</h2>")
        elif b.startswith("```"):
            h.append(f"<pre>{esc(b.strip('`').strip())}</pre>")
        elif b.startswith("> "):
            h.append(f"<blockquote>{esc(b[2:])}</blockquote>")
        else:
            h.append("<p>" + esc(b).replace("\n", "<br>") + "</p>")
    h.append("</body></html>")
    return "\n".join(h)


def write_report(finding_id: int, fmt: str = "md",
                 approved_human: bool = False) -> Dict[str, Any]:
    f = repo.get_finding(finding_id)
    if not f:
        return {"ok": False, "error": "finding not found"}
    program = repo.get_program(f["program_id"]) or {}
    evid = repo.list_evidence(finding_id)
    fmt = (fmt or "md").lower()
    if fmt == "md":
        content = build_markdown(f, program, evid)
    elif fmt == "html":
        content = build_html(f, program, evid)
    elif fmt == "json":
        content = build_json(f, program, evid)
    else:
        return {"ok": False, "error": f"unsupported format: {fmt}"}
    name = f"finding-{finding_id}-{_dt.datetime.now().strftime('%Y%m%d-%H%M%S')}.{fmt}"
    path = config.reports_dir() / name
    path.write_text(content, encoding="utf-8")
    repo.add_report(finding_id, fmt, str(path),
                    approved_by_human=int(bool(approved_human)))
    return {"ok": True, "path": str(path), "format": fmt,
            "approved_by_human": bool(approved_human)}
