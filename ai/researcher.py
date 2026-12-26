"""AI researcher workflows (explain / draft hypothesis).

The model's answer is validated, labeled "AI suggestion" everywhere, and
stored as evidence/hypothesis DRAFT — it can NEVER change a finding status.
The workflow starts llama-server on demand and stops it afterwards, so the
model is only in RAM while actually needed.
"""
from __future__ import annotations

from pathlib import Path
from typing import Dict, Optional

from ai import output_validator as V
from ai.context_builder import build_explain_context
from ai.local_adapter import LocalAI
from security import audit_log
from storage import repositories as repo

TEMPLATES = Path(__file__).resolve().parent / "prompt_templates"


def _template(name: str) -> str:
    return (TEMPLATES / name).read_text("utf-8")


def _providers():
    """Provider chain: local model first, then online (if configured)."""
    out = []
    try:
        local = LocalAI()
        if local.available():
            out.append(local)
    except Exception:
        pass
    try:
        from ai.online_adapter import OnlineAI
        online = OnlineAI()
        if online.available():
            out.append(online)
    except Exception:
        pass
    return out


_SYS_JSON = ("You are a precise security research assistant. Reply with "
             "strict JSON only.")


def _ask(prompt: str, max_tokens: int, validator):
    """Try providers in order (local -> online). The validator decides if
    an answer is usable; on failure (error OR invalid output) the next
    provider is tried. Returns (ok, cleaned_or_error_text, provider_name)."""
    msgs = [{"role": "system", "content": _SYS_JSON},
            {"role": "user", "content": prompt}]
    errors = []
    for prov in _providers():
        started = False
        try:
            if isinstance(prov, LocalAI) and not prov.is_up():
                prov.start()
                started = True
            raw = prov.complete(msgs, max_tokens=max_tokens)
            ok, err, cleaned = validator(V.extract_json(raw))
            if ok:
                if isinstance(cleaned, dict):
                    cleaned.setdefault("provider", prov.name)
                    if not isinstance(prov, LocalAI):
                        # online use is never silent
                        cleaned["online"] = True
                        if errors:
                            cleaned["fallback"] = True
                            audit_log.log(
                                "ai", "ONLINE fallback used ("
                                f"{prov.name}) after: "
                                f"{'; '.join(errors)[:160]}")
                return True, cleaned, prov.name
            errors.append(f"{prov.name}: invalid output ({err})")
        except Exception as e:
            errors.append(f"{prov.name}: {type(e).__name__}: {e}")
        finally:
            if isinstance(prov, LocalAI) and (started or prov.proc):
                prov.stop()  # free RAM: model only lives during the request
    return False, "; ".join(errors) or "no AI provider available", "none"


def ask(question: str) -> Dict:
    """Free-form question through the provider chain (local -> online)."""
    msgs = [{"role": "system", "content":
             "You are a precise application-security research assistant. "
             "Be concise and honest about uncertainty."},
            {"role": "user", "content": (question or "")[:4000]}]
    errors = []
    for prov in _providers():
        started = False
        try:
            if isinstance(prov, LocalAI) and not prov.is_up():
                prov.start()
                started = True
            text = (prov.complete(msgs, max_tokens=500) or "").strip()
            if text:
                audit_log.log("ai", f"ask ({prov.name}, {V.AI_LABEL})")
                return {"ok": True, "answer": text[:4000],
                        "provider": prov.name, "label": V.AI_LABEL}
            errors.append(f"{prov.name}: empty answer")
        except Exception as e:
            errors.append(f"{prov.name}: {type(e).__name__}: {e}")
        finally:
            if isinstance(prov, LocalAI) and (started or prov.proc):
                prov.stop()
    return {"ok": False,
            "error": "; ".join(errors) or "no AI provider available"}


def explain_finding(finding_id: int, root: Optional[str] = None) -> Dict:
    f = repo.get_finding(finding_id)
    if not f:
        return {"ok": False, "error": "finding not found"}
    ctx = build_explain_context(f, root)
    prompt = _template("explain.txt").replace("{context}", ctx)
    ok, cleaned, prov = _ask(prompt, 480, V.validate_explain)
    if not ok:
        return {"ok": False, "error": f"AI failed: {cleaned}"}
    # persist as redacted evidence note, labeled as AI suggestion
    text = (f"[{V.AI_LABEL} · provider: {prov}]\n{cleaned['explanation']}\n"
            f"confidence: {cleaned['confidence']}")
    for c in cleaned["claims"]:
        text += f"\n- ({c['basis']}) {c['text']}"
    repo.add_evidence(f["program_id"], finding_id, "note",
                      redacted_text=text[:4000], tool=prov,
                      tool_version="local/online")
    audit_log.log("ai", f"explained finding {finding_id} ({prov}, ai suggestion)")
    return {"ok": True, "suggestion": cleaned, "provider": prov}


def draft_hypothesis(finding_id: int) -> Dict:
    """AI-drafted hypothesis -> stored as DRAFT, created_by='ai',
    needs human approval before anything else can happen."""
    f = repo.get_finding(finding_id)
    if not f:
        return {"ok": False, "error": "finding not found"}
    ctx = build_explain_context(f, None)
    prompt = _template("hypothesis.txt").replace("{context}", ctx)
    ok, cleaned, prov = _ask(prompt, 480, V.validate_hypothesis)
    if not ok:
        return {"ok": False, "error": f"AI failed: {cleaned}"}
    hid = repo.add_hypothesis(
        f["program_id"], finding_id=finding_id,
        title=f"[AI suggestion] {cleaned['title']}",
        category=f["category"], basis=f"finding #{finding_id}",
        logic=cleaned.get("logic", ""),
        preconditions=cleaned.get("preconditions", ""),
        proposed_test=cleaned.get("proposed_test", ""),
        risk=cleaned.get("risk", ""),
        expected_result=cleaned.get("expected_result", ""),
        refuting_result=cleaned.get("refuting_result", ""),
        status="DRAFT", confidence=cleaned["confidence"], created_by="ai")
    audit_log.log("ai", f"drafted hypothesis {hid} for finding {finding_id} "
                        f"({prov}, AI suggestion, DRAFT)")
    return {"ok": True, "hypothesis_id": hid, "suggestion": cleaned,
            "provider": prov}


_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def _scan_context(program_id: int, limit: int = 12):
    from security.redaction import redact_text
    findings = repo.list_findings(program_id)
    findings.sort(key=lambda f: (_SEV_ORDER.get(f["severity"], 9), f["id"]))
    lines = [f"FINDINGS (total {len(findings)}; showing "
             f"{min(limit, len(findings))}):"]
    for f in findings[:limit]:
        ev = redact_text((f["observed_result"] or "")[:220]).replace("\n", " ")
        lines.append(f"- id={f['id']} [{f['severity']}] {f['category']} "
                     f"{f['location']} (cwe={f['cwe'] or '-'}) "
                     f"tools={f['source_tool']} :: {ev}")
    if not findings:
        lines.append("(no findings)")
    return "\n".join(lines), findings


def summarize_scan(program_id: int, limit: int = 12) -> Dict:
    """One-shot overall scan summary from the local model (single call:
    the server is started, asked once, then stopped to free RAM)."""
    ctx, findings = _scan_context(program_id, limit)
    prompt = _template("summary.txt").replace("{context}", ctx)
    ok, cleaned, prov = _ask(prompt, 700, V.validate_summary)
    if not ok:
        return {"ok": False, "error": f"AI failed: {cleaned}"}
    audit_log.log("ai", f"scan summary program={program_id} ({prov}, {V.AI_LABEL})")
    return {"ok": True, "summary": cleaned, "findings_count": len(findings),
            "provider": prov}


def draft_report(finding_id: int, apply: bool = False) -> Dict:
    """AI-draft the report's impact/remediation sections for ONE finding.
    Stored as a labeled evidence note; only written into the finding when
    the researcher passes apply=True (reviewed_by_human stays untouched)."""
    f = repo.get_finding(finding_id)
    if not f:
        return {"ok": False, "error": "finding not found"}
    ctx = build_explain_context(f, None)
    if f.get("remediation"):
        ctx += f"\nEXISTING REMEDIATION NOTE: {f['remediation'][:300]}"
    prompt = _template("report_draft.txt").replace("{context}", ctx)
    ok, cleaned, prov = _ask(prompt, 520, V.validate_report_draft)
    if not ok:
        return {"ok": False, "error": f"AI failed: {cleaned}"}
    text = (f"[{V.AI_LABEL} · provider: {prov} — report draft]\n"
            f"IMPACT: {cleaned['impact']}\n"
            f"REMEDIATION: {cleaned['remediation']}\nNOTES: {cleaned['notes']}")
    repo.add_evidence(f["program_id"], finding_id, "note",
                      redacted_text=text[:4000], tool=prov,
                      tool_version="local/online")
    if apply:
        repo.update_finding(finding_id, impact=cleaned["impact"],
                            remediation=cleaned["remediation"])
    audit_log.log("ai", f"report draft finding {finding_id} "
                        f"({prov}, applied={apply}, {V.AI_LABEL})")
    return {"ok": True, "draft": cleaned, "applied": bool(apply),
            "provider": prov}
