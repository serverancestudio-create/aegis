"""Professional reporting engine (AEGIS v1.7).

Writes optional extra report artifacts next to the two default reports:
  findings.json  full finding model (schema aegis.finding.model/1.7)
  report.json    summary + tools + correlations + plan
  report.md      professional English technical report
  report.html    self-contained HTML rendering of report.md
  findings.csv   flat findings table
  report.sarif   SARIF 2.1.0 for code findings
Nothing here invents data: every value comes from the finding model.
"""
from __future__ import annotations

import csv
import html as _html
import json
import os

from core.config import APP_VERSION

FORMATS = ("json", "md", "html", "csv", "sarif")
_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning",
          "LOW": "note", "INFO": "note"}


def _chmod600(p: str) -> None:
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


def _w(out: str, name: str, text: str) -> str:
    p = os.path.join(out, name)
    with open(p, "w", encoding="utf-8") as fh:
        fh.write(text)
    _chmod600(p)
    return p


def _rules_key(f: dict) -> str:
    import re
    k = f"{f.get('tool')}:{f.get('rule')}"
    return re.sub(r"[^A-Za-z0-9_.:-]", "_", k)[:120]


def build_english_report(model: dict, *, source: str, mode: str,
                         started: str, finished: str, plan=None,
                         level: str = "deep") -> str:
    st = model["stats"]
    tools = model["tools"]
    executed = [t for t in tools if t["state"] in ("CHECKED",)]
    not_checked = [t for t in tools if t["state"] not in ("CHECKED",)]
    L = ["# AEGIS Security Assessment Report", "",
         f"- Generated: {model['meta']['generated']} · AEGIS v{APP_VERSION}",
         f"- Target: `{source}`",
         f"- Mode: {mode} (level: {level})",
         f"- Scan started: {started} · finished: {finished}",
         f"- Model schema: {model['meta']['schema']}", ""]
    L += ["## 1. Executive Summary", "",
          f"The scan produced **{st['total']} finding(s)** across "
          f"{len(executed)} executed tool(s). "
          f"Validation: " + ", ".join(
              f"{k}: {v}" for k, v in st["by_validation"].items()) + ".", "",
          "Severity distribution: " + ", ".join(
              f"{k}: {v}" for k, v in st["by_severity"].items()),
          "", "This report describes machine-observed results only. It "
          "contains no remediation advice and makes no claim that the target "
          "is secure: a scan that finds nothing is not proof of safety.", ""]
    L += ["## 2. Scan Scope and Configuration", "",
          f"- Authorized target: `{source}`",
          f"- Scope enforcement: {'authorized + scope + DNS/SSRF guard' if mode == 'web' else 'local extracted copy; the scanned code is never executed'}",
          "- Network access: offline by default; online-dependent tools are "
          "explicitly gated and reported as NOT_CHECKED when disabled.", ""]
    L += ["## 3. Tools Executed", "",
          "| Tool | Version | State | Findings | Notes |", "|---|---|---|---|---|"]
    for t in executed:
        L.append(f"| {t['tool']} | {(t['version'] or '-')[:40]} | {t['state']} | "
                 f"{t['findings']} | DONE |")
    L += ["", "## 4. Tools Not Executed or Incomplete", "",
          "| Tool | State | Reason |", "|---|---|---|"]
    if not not_checked:
        L.append("| - | - | none |")
    for t in not_checked:
        L.append(f"| {t['tool']} | {t['state']} | "
                 f"{str(t.get('reason') or '').replace('|', '/')[:120]} |")
    if plan:
        skipped = [d for d in plan if not d.get("run")]
        if skipped:
            L += ["", "Planner decisions (tools intentionally skipped):", ""]
            for d in skipped:
                L.append(f"- `{d['tool']}` — {d.get('reason', '')}")
    L += ["", "## 5. Coverage", "",
          f"- Tools planned: {len(tools)} · executed successfully: "
          f"{len(executed)} · skipped/failed/not checked: {len(not_checked)}"]
    states = {}
    for t in tools:
        states[t["state"]] = states.get(t["state"], 0) + 1
    L.append("- Tool terminal states: " + ", ".join(
        f"{k}: {v}" for k, v in sorted(states.items())))
    L.append("- A scan is COMPLETE only when every planned tool reached a "
             "terminal state (CHECKED/NOT_CHECKED/FAILED/CANCELLED).")
    L.append("")
    L += ["## 6. Findings by Severity", "",
          "| Severity | Count |", "|---|---|"]
    for k, v in st["by_severity"].items():
        L.append(f"| {k} | {v} |")
    L += ["", "## 7. Validation Summary", "",
          "Validation is evidence-based and deterministic: symbols like "
          "`confirmed` require the reported source line to match the rule "
          "signature; cross-tool agreement yields `strongly_supported`.", "",
          "| Status | Count |", "|---|---|"]
    for k, v in st["by_validation"].items():
        L.append(f"| {k} | {v} |")
    groups: dict = {}
    for f in model["findings"]:
        if f.get("dup_group"):
            groups.setdefault(f["dup_group"], []).append(f)
    L += ["", "## 8. Duplicate Groups", ""]
    if not groups:
        L.append("No cross-tool duplicate groups were formed.")
    else:
        L += ["| Group | Tools | Location | Finding IDs |", "|---|---|---|---|"]
        for gid, arr in sorted(groups.items()):
            loc = f"{arr[0].get('file')}:{arr[0].get('line')}"
            L.append(f"| {gid} | {', '.join(sorted({a['tool'] for a in arr}))} | "
                     f"`{loc}` | {', '.join('#' + str(a['id']) for a in arr)} |")
    L += ["", "## 9. Correlations and Risk Prioritisation", ""]
    L.append("Risk score = min(10, severity_weight × confidence_mul × "
             "validation_mul + exposure_bonus + corroboration_bonus). "
             "Weights: severity CRITICAL 10 / HIGH 7 / MEDIUM 4 / LOW 2 / "
             "INFO 1; confidence HIGH 1.0 / MEDIUM 0.85 / LOW 0.65; "
             "validation confirmed 1.0 / strongly_supported 0.85 / "
             "potential 0.65 / unverified 0.5; exposure +1.0 (web target) or "
             "+0.5 (infra/config file); corroboration +0.5.")
    L.append("")
    if model["correlations"]:
        for c in model["correlations"]:
            L.append(f"- **{c['rule']}** — {c['description']}")
    else:
        L.append("No cross-finding correlations were triggered.")
    if st.get("top_risk"):
        L += ["", "Top risks:", "",
              "| ID | Risk | Severity | Title | Location |",
              "|---|---|---|---|---|"]
        for r in st["top_risk"]:
            L.append(f"| #{r['id']} | {r['risk']} | {r['severity']} | "
                     f"{r['title'][:60]} | `{r['file']}:{r['line']}` |")
    L += ["", "## 10. Findings Detail", ""]
    if not model["findings"]:
        L.append("No findings were produced by the tools that ran.")
    for f in model["findings"]:
        v = f["verification"]
        L += [f"### #{f['id']} · {f['severity']} · {f['title']}", "",
              f"- Tool: `{f['tool']}` · Rule: `{f['rule']}` · UID: `{f['uid']}`",
              f"- Confidence: {f['confidence']} · Validation: **{v['status']}** ({v['reason']})",
              f"- Risk score: {f['risk'].get('score')} · Category: {f['category']} · "
              f"CWE: {f['cwe'] or '-'} · CVE: {f['cve'] or f.get('advisory_id') or '-'}",
              f"- Location: `{f['file']}:{f['line']}`" +
              (f" · Duplicate group: {f['dup_group']}" if f.get("dup_group") else ""),
              f"- Description: {f['description']}"]
        if f.get("evidence"):
            L += ["", "```", f["evidence"][:400], "```"]
        L.append("")
    L += ["## 11. Limitations", "",
          "- Static analysis cannot prove absence of vulnerabilities.",
          "- Web checks run in read-only mode with rate limits; no "
          "exploitation or authentication attacks are performed.",
          "- Tools reported as NOT_CHECKED were not executed; the reason is "
          "recorded above and their coverage is missing from the result.",
          "- Evidence snippets are redacted for common secret patterns.",
          "- No remediation recommendations are included by design.", ""]
    L += ["## 12. Final Assessment", "",
          f"{st['total']} finding(s), of which "
          f"{st['by_validation'].get('confirmed', 0)} confirmed and "
          f"{st['by_validation'].get('strongly_supported', 0)} strongly "
          f"supported. Highest risk score: "
          f"{(st['top_risk'][0]['risk'] if st.get('top_risk') else 0)}.", ""]
    return "\n".join(L)


def build_sarif(model: dict, source: str) -> dict:
    rules = {}
    results = []
    for f in model["findings"]:
        rid = _rules_key(f)
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": f"{f['tool']}:{f['rule']}"[:120],
                "shortDescription": {"text": f["title"][:160]},
                "properties": {"category": f["category"],
                               "cwe": f["cwe"],
                               "tool": f["tool"]},
            }
        loc = f.get("file") or f.get("target") or source
        results.append({
            "ruleId": rid,
            "level": _LEVEL.get(f["severity"], "note"),
            "message": {"text": (f["description"] or f["title"])[:400]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": str(loc)[:300]},
                    "region": {"startLine": max(1, int(f.get("line") or 0))},
                }
            }],
            "partialFingerprints": {"aegisUid": f["uid"]},
            "properties": {
                "severity": f["severity"], "confidence": f["confidence"],
                "validation": f["verification"]["status"],
                "risk": f["risk"].get("score"), "tool": f["tool"],
                "rule": f["rule"], "cwe": f["cwe"],
                "cve": f["cve"], "uid": f["uid"],
                "dupGroup": f.get("dup_group"),
            },
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "AEGIS", "version": APP_VERSION,
                                "semanticVersion": APP_VERSION,
                                "rules": list(rules.values())}},
            "automationDetails": {"id": f"aegis/{model['meta']['mode']}"},
            "results": results,
        }],
    }


def build_csv_text(model: dict) -> str:
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "uid", "severity", "confidence", "validation",
                "risk_score", "category", "cwe", "cve", "tool", "rule",
                "file", "line", "target", "title"])
    for f in model["findings"]:
        w.writerow([f["id"], f["uid"], f["severity"], f["confidence"],
                    f["verification"]["status"], f["risk"].get("score"),
                    f["category"], f["cwe"], f["cve"] or f.get("advisory_id") or "",
                    f["tool"], f["rule"], f["file"], f["line"],
                    f["target"], f["title"]])
    return buf.getvalue()


def write_reports(out_dir: str, model: dict, *, source: str, mode: str,
                  started: str, finished: str, plan=None, level: str = "deep",
                  formats=None) -> dict:
    """Write the requested report formats into out_dir. Returns {fmt: path}."""
    fmt = set(formats or FORMATS)
    out_dir = os.path.abspath(out_dir)
    os.makedirs(out_dir, exist_ok=True)
    paths: dict = {}
    if "json" in fmt:
        paths["json"] = _w(out_dir, "findings.json", json.dumps(
            {"schema": model["meta"]["schema"],
             "meta": {**model["meta"], "started": started,
                      "finished": finished, "level": level},
             "findings": model["findings"], "tools": model["tools"],
             "correlations": model["correlations"],
             "stats": model["stats"], "plan": plan or []},
            indent=1, ensure_ascii=False, default=str))
        paths["report"] = _w(out_dir, "report.json", json.dumps(
            {"meta": {**model["meta"], "started": started,
                      "finished": finished, "level": level},
             "stats": model["stats"], "tools": model["tools"],
             "correlations": model["correlations"], "plan": plan or []},
            indent=1, ensure_ascii=False, default=str))
    md = None
    if fmt & {"md", "html"}:
        md = build_english_report(model, source=source, mode=mode,
                                  started=started, finished=finished,
                                  plan=plan, level=level)
    if "md" in fmt:
        paths["md"] = _w(out_dir, "report.md", md)
    if "html" in fmt:
        esc = _html.escape
        paths["html"] = _w(out_dir, "report.html",
            "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            f"<title>AEGIS Report — {esc(source)[:80]}</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:1000px;"
            "margin:2rem auto;padding:0 1rem;color:#1b1b1b}"
            "pre{background:#f5f5f5;padding:1rem;white-space:pre-wrap;"
            "border-radius:6px}</style></head><body>"
            f"<pre>{esc(md)}</pre></body></html>")
    if "csv" in fmt:
        paths["csv"] = _w(out_dir, "findings.csv", build_csv_text(model))
    if "sarif" in fmt:
        paths["sarif"] = _w(out_dir, "report.sarif", json.dumps(
            build_sarif(model, source), indent=1, ensure_ascii=False,
            default=str))
    return paths
