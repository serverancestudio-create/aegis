"""Final unified finding model (AEGIS v1.7).

Deterministic post-processing on top of the raw tool entries (no AI, no net):
  normalize -> duplicate grouping -> evidence-based validation -> risk score
  -> correlations.
Nothing here ever deletes or rewrites a tool finding.
"""
from __future__ import annotations

import hashlib
import os
import re

from core import config
from security.redaction import redact_text

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
CONFIDENCES = ("HIGH", "MEDIUM", "LOW")
STATUSES = ("confirmed", "strongly_supported", "potential", "unverified",
            "false_positive", "accepted_risk")
_SEV_W = {"CRITICAL": 10.0, "HIGH": 7.0, "MEDIUM": 4.0, "LOW": 2.0,
          "INFO": 1.0}
_CONF_M = {"HIGH": 1.0, "MEDIUM": 0.85, "LOW": 0.65}
_VAL_M = {"confirmed": 1.0, "strongly_supported": 0.85, "potential": 0.65,
          "unverified": 0.5, "false_positive": 0.0, "accepted_risk": 0.0}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
CWE_RE = re.compile(r"CWE-\d+")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f-]{27,}$")


def _uid(tool: str, rule: str, file: str, line: int, cwe: str) -> str:
    h = hashlib.sha1(f"{tool}|{rule}|{file}|{line}|{cwe}".encode()).hexdigest()
    return h[:12]


def _norm_sev(v) -> str:
    v = str(v or "").upper()
    return v if v in SEVERITIES else "INFO"


def _norm_conf(v) -> str:
    v = str(v or "").upper()
    return v if v in CONFIDENCES else "MEDIUM"


def _extract_cve(*texts) -> str:
    for t in texts:
        m = CVE_RE.search(str(t or ""))
        if m:
            return m.group(0)
    return ""


def _extract_id(tool: str, rule: str) -> str:
    """OSV/GHSA identifiers become cve/cwe-like ids when present."""
    r = str(rule or "")
    m = re.search(r"(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})", r, re.I)
    if m:
        return "" if CVE_RE.search(r) else m.group(1)
    return ""


def normalize(entries: list, source: str, mode: str, ts: str) -> list:
    out = []
    for e in entries:
        file_ = str(e.get("file") or "")
        line = int(e.get("line") or 0)
        cwe = ""
        m = CWE_RE.search(str(e.get("cwe") or ""))
        if m:
            cwe = m.group(0)
        cve = _extract_cve(e.get("rule"), e.get("message"), e.get("evidence"))
        evidence = redact_text(str(e.get("evidence") or ""))[:400]
        f = {
            "id": e.get("id"),
            "uid": _uid(e.get("tool", ""), e.get("rule", ""), file_, line, cwe),
            "tool": str(e.get("tool") or ""),
            "rule": str(e.get("rule") or ""),
            "title": f"{e.get('family') or 'finding'}: {e.get('rule') or e.get('tool')}",
            "description": redact_text(str(e.get("message") or ""))[:400],
            "severity": _norm_sev(e.get("severity")),
            "confidence": _norm_conf(e.get("confidence")),
            "category": str(e.get("family") or "other"),
            "cwe": cwe,
            "cve": cve,
            "advisory_id": _extract_id(str(e.get("tool") or ""), str(e.get("rule") or "")),
            "file": file_,
            "line": line,
            "column": 0,
            "target": source if mode == "web" else file_,
            "evidence": evidence,
            "remediation": "",   # deliberate project rule: describe, no fix advice
            "verification": {"status": "unverified", "reason": "", "evidence": ""},
            "first_detected": ts,
            "dup_group": None,
            "dup_group_size": 1,
            "dup_tools": [],
            "risk": {},
        }
        out.append(f)
    return out


def assign_dup_groups(findings: list) -> int:
    """Group same-location, same-category (or same CWE) findings, line ±3."""
    items = [f for f in findings if f.get("file")]
    items.sort(key=lambda x: (x["file"], x.get("cwe") or x.get("category") or "",
                              x.get("line") or 0, x.get("tool") or ""))
    clusters = []
    for f in items:
        key = f.get("cwe") or f.get("category") or "other"
        ln = f.get("line") or 0
        placed = False
        for c in clusters:
            if (c["file"] == f["file"] and c["key"] == key
                    and abs(ln - c["last"]) <= 3):
                c["members"].append(f)
                c["last"] = ln
                placed = True
                break
        if not placed:
            clusters.append({"file": f["file"], "key": key, "last": ln,
                             "members": [f]})
    n = 0
    for c in clusters:
        if len(c["members"]) > 1:
            n += 1
            gid = f"G{n}"
            tools = sorted({m.get("tool") for m in c["members"]})
            for m in c["members"]:
                m["dup_group"] = gid
                m["dup_group_size"] = len(c["members"])
                m["dup_tools"] = tools
    return n


# Deterministic source signatures used ONLY to verify an already-reported
# finding (never to discover new ones). The scanned file is read as text.
_SIGS = {
    "deserialization": [r"yaml\.load\(", r"yaml\.unsafe_load",
                         r"pickle\.loads?\s*\(", r"marshal\.loads?\s*\("],
    "sqli": [r"\.execute\(", r"execute\(", r"cursor\("],
    "cmdi": [r"shell\s*=\s*True", r"os\.system\(", r"subprocess\.",
             r"exec\.Command\(", r"\bsystem\("],
    "rce": [r"\beval\(", r"\bexec\("],
    "traversal": [r"\bopen\(", r"send_file\("],
    "crypto": [r"md5", r"sha1"],
    "config": [r"debug\s*=\s*True", r"DEBUG\s*=\s*True", r"verify\s*=\s*False"],
    "secret": [r"(?i)(secret|password|passwd|api[_-]?key|token|AKIA|ghp_|"
               r"sk-|private key)"],
    "ssti": [r"render_template_string"],
    "memory": [r"strcpy", r"sprintf", r"\bgets\(", r"memcpy"],
    "rails": [r"where\(", r"system\(", r"render inline"],
}


def _source_match(root: str, f: dict):
    """Read the reported line (±1) inside root and test the family signature.
    Returns True/False/None (None = cannot verify)."""
    fam = f.get("category") or ""
    sigs = _SIGS.get(fam)
    if not root or not sigs or not f.get("file"):
        return None
    try:
        root_r = os.path.realpath(root)
        p = os.path.realpath(os.path.join(root_r, f["file"]))
        if not p.startswith(root_r + os.sep) or not os.path.isfile(p):
            return None
        if os.path.getsize(p) > 2_000_000:
            return None
        with open(p, encoding="utf-8", errors="ignore") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return None
    ln = int(f.get("line") or 0)
    if ln <= 0:
        window = lines[:50]
    else:
        window = lines[max(0, ln - 2):ln + 1]
    blob = "\n".join(window)
    return any(re.search(rx, blob) for rx in sigs)


def validate(findings: list, root=None, mode: str = "code") -> None:
    """Evidence-based validation. Preserves the reason and the evidence used."""
    for f in findings:
        dup = int(f.get("dup_group_size") or 1)
        st, why, ev = "unverified", "", ""
        if mode == "web":
            if f.get("tool") == "aegis-webcheck" and f.get("severity") != "INFO":
                st, why = "confirmed", "direct observation of the HTTP response by AEGIS webcheck"
                ev = (f.get("description") or "")[:200]
            elif dup >= 2:
                st, why = "strongly_supported", "reported by multiple web tools"
            elif f.get("severity") == "INFO":
                st, why = "potential", "informational observation"
            else:
                st, why = "potential", "single web tool report; not independently verified"
        else:
            fam = f.get("category") or ""
            is_advisory = str(f.get("rule") or "").lower().startswith("eol")
            ext_ok = not (fam == "rails" and not str(f.get("file") or "").endswith(".rb"))
            matched = (_source_match(root, f)
                       if (fam in _SIGS and not is_advisory and ext_ok) else None)
            if fam == "dependency" and (f.get("cve") or f.get("advisory_id")):
                st, why = "strongly_supported", "matched from the OSV vulnerability database"
                ev = f.get("cve") or f.get("advisory_id") or ""
            elif matched is True:
                st, why = "confirmed", "source line matches the rule signature"
                ev = (f.get("description") or "")[:200]
            elif matched is False:
                if dup <= 1:
                    st, why = "false_positive", ("rule signature not present at the "
                                                  "reported line (single-tool report)")
                else:
                    st, why = "potential", ("signature not found at line but "
                                             "corroborated by another tool")
            elif f.get("tool") == "aegis-taint" and f.get("evidence"):
                st, why = "strongly_supported", "deterministic AST data-flow path evidence"
                ev = str(f.get("evidence"))[:200]
            elif dup >= 2:
                st, why = "strongly_supported", "reported by 2+ tools at the same location"
                ev = ", ".join(f.get("dup_tools") or [])
            elif f.get("evidence"):
                st, why = "potential", "single-tool report with evidence"
                ev = str(f.get("evidence"))[:160]
            else:
                st, why = "unverified", "single-tool report without verifiable evidence"
        f["verification"] = {"status": st, "reason": why, "evidence": ev}


def score_risk(findings: list, mode: str = "code") -> None:
    """Transparent, documented risk score (0..10), never inventing impact."""
    for f in findings:
        sw = _SEV_W.get(f.get("severity"), 1.0)
        cm = _CONF_M.get(f.get("confidence"), 0.85)
        vm = _VAL_M.get(f["verification"]["status"], 0.5)
        exposure = 1.0 if mode == "web" else 0.0
        lowf = (f.get("file") or "").lower()
        if mode == "code" and f.get("severity") in ("CRITICAL", "HIGH", "MEDIUM") \
                and any(k in lowf for k in ("dockerfile", "docker-compose", ".tf",
                                            "k8s", ".yaml", ".yml", ".env")):
            exposure = max(exposure, 0.5)
        corrob = 0.5 if int(f.get("dup_group_size") or 1) >= 2 else 0.0
        score = min(10.0, round(sw * cm * vm + exposure + corrob, 2))
        f["risk"] = {
            "score": score,
            "severity_weight": sw,
            "confidence_multiplier": cm,
            "validation_multiplier": vm,
            "exposure_bonus": exposure,
            "corroboration_bonus": corrob,
            "formula": "min(10, sev_w * conf_m * valid_m + exposure + corroboration)",
        }


def correlate(findings: list) -> list:
    out = []
    byfile: dict = {}
    for f in findings:
        if f.get("file"):
            byfile.setdefault(f["file"], []).append(f)
    for fn, arr in sorted(byfile.items()):
        cats = {a["category"] for a in arr
                if a["category"] not in ("fingerprint", "asset",
                                         "api-surface", "code-quality")}
        if len(cats) >= 2:
            out.append({
                "rule": "multi-weakness-file", "target": fn,
                "finding_ids": [a["id"] for a in arr],
                "description": (f"فایل {fn} دارای {len(cats)} دستهٔ ضعف متفاوت "
                                f"است: {', '.join(sorted(cats))}")})
    groups: dict = {}
    for f in findings:
        if f.get("dup_group"):
            groups.setdefault(f["dup_group"], []).append(f)
    for gid, arr in sorted(groups.items()):
        tools = sorted({a["tool"] for a in arr})
        if len(tools) >= 2:
            out.append({
                "rule": "cross-tool-corroborated", "target": arr[0].get("file"),
                "finding_ids": [a["id"] for a in arr],
                "description": (f"گروه {gid}: {len(tools)} ابزار مستقل همین نقطه را "
                                f"گزارش کرده‌اند ({', '.join(tools)})")})
    secrets = [f for f in findings if f["category"] == "secret"]
    deps = [f for f in findings if f["category"] == "dependency"
            and (f.get("cve") or f.get("advisory_id"))]
    if secrets and deps:
        out.append({
            "rule": "secrets-and-vulnerable-deps", "target": None,
            "finding_ids": [a["id"] for a in (secrets[:10] + deps[:10])],
            "description": (f"{len(secrets)} یافتهٔ اسرار و {len(deps)} "
                            "آسیب‌پذیری وابستگی هم‌زمان وجود دارد (ریسک تجمیعی)")})
    return out


def build_model(entries: list, per_tool: list, source: str, mode: str,
                root=None, ts: str | None = None) -> dict:
    ts = ts or config.utcnow()
    findings = normalize(entries, source, mode, ts)
    ngroups = assign_dup_groups(findings)
    validate(findings, root=root, mode=mode)
    score_risk(findings, mode=mode)
    corr = correlate(findings)
    sev = {s: 0 for s in SEVERITIES}
    stat = {s: 0 for s in STATUSES}
    for f in findings:
        sev[f["severity"]] += 1
        stat[f["verification"]["status"]] += 1
    tools = [{"tool": t.get("tool"), "state": t.get("state"),
              "reason": (t.get("reason") or ""),
              "version": (t.get("version") or ""),
              "findings": len(t.get("findings") or [])} for t in per_tool]
    top = sorted(({"id": f["id"], "risk": f["risk"]["score"],
                   "severity": f["severity"], "title": f["title"],
                   "file": f["file"], "line": f["line"]}
                  for f in findings), key=lambda x: -x["risk"])[:10]
    return {
        "meta": {"source": source, "mode": mode, "generated": ts,
                 "schema": "aegis.finding.model/1.7"},
        "findings": findings,
        "correlations": corr,
        "dup_groups": ngroups,
        "tools": tools,
        "stats": {"total": len(findings), "by_severity": sev,
                  "by_validation": stat,
                  "dup_groups": ngroups,
                  "correlations": len(corr), "top_risk": top},
    }
