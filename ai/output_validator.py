"""AI output validator: strict schema, whitelist of fields, hard caps.

The validator NEVER accepts fields that could change state (status,
confirmed, submitted...). Everything it returns is labeled as an AI
suggestion. AI can never confirm a finding or approve a hypothesis.
"""
from __future__ import annotations

import json
from typing import Any, Dict, Optional, Tuple

AI_LABEL = "AI suggestion (not verified)"
_ALLOWED_EXPLAIN = {"explanation", "confidence", "claims"}
_ALLOWED_HYPO = {"title", "logic", "preconditions", "proposed_test", "risk",
                 "expected_result", "refuting_result", "confidence"}
_CONF = {"low", "medium", "high"}
_BASIS = {"evidence", "inference", "unknown"}


def extract_json(text: str) -> Optional[Dict[str, Any]]:
    if not text:
        return None
    t = text.strip()
    if "```" in t:
        for p in t.split("```"):
            p = p.strip()
            if p.startswith("{"):
                t = p
                break
    start = t.find("{")
    if start < 0:
        return None
    depth = 0
    for i in range(start, len(t)):
        if t[i] == "{":
            depth += 1
        elif t[i] == "}":
            depth -= 1
            if depth == 0:
                try:
                    obj = json.loads(t[start:i + 1])
                except json.JSONDecodeError:
                    return None
                return obj if isinstance(obj, dict) else None
    return None


def _clean(obj: dict, allowed: set, must: set) -> Tuple[bool, str, Dict[str, Any]]:
    for k in must:
        v = obj.get(k)
        if not isinstance(v, str) or not v.strip():
            return False, f"missing/empty required field: {k}", {}
    cleaned: Dict[str, Any] = {}
    for k in allowed:
        v = obj.get(k)
        if isinstance(v, str):
            cleaned[k] = v.strip()[:2000]
    conf = str(obj.get("confidence", "")).lower()
    cleaned["confidence"] = conf if conf in _CONF else "low"
    cleaned["label"] = AI_LABEL
    return True, "", cleaned


def validate_explain(obj: Optional[dict]) -> Tuple[bool, str, Dict[str, Any]]:
    if not isinstance(obj, dict):
        return False, "not a JSON object", {}
    ok, err, cleaned = _clean(obj, _ALLOWED_EXPLAIN, {"explanation"})
    if not ok:
        return False, err, {}
    claims = []
    for c in (obj.get("claims") or [])[:8]:
        if isinstance(c, dict) and isinstance(c.get("text"), str):
            basis = str(c.get("basis", "unknown")).lower()
            claims.append({"text": c["text"][:400],
                           "basis": basis if basis in _BASIS else "unknown"})
    cleaned["claims"] = claims
    return True, "", cleaned


def validate_hypothesis(obj: Optional[dict]) -> Tuple[bool, str, Dict[str, Any]]:
    if not isinstance(obj, dict):
        return False, "not a JSON object", {}
    return _clean(obj, _ALLOWED_HYPO,
                  {"title", "logic", "proposed_test", "expected_result",
                   "refuting_result"})


def validate_summary(obj: Optional[dict]) -> Tuple[bool, str, Dict[str, Any]]:
    """Validator for the one-page scan summary. Only these fields survive:
    summary, overall_confidence, findings[{id, note, confidence}] + label."""
    if not isinstance(obj, dict):
        return False, "not a JSON object", {}
    summary = obj.get("summary")
    if not isinstance(summary, str) or not summary.strip():
        return False, "missing/empty summary", {}
    out: Dict[str, Any] = {"summary": summary.strip()[:3000]}
    conf = str(obj.get("overall_confidence", "")).lower()
    out["overall_confidence"] = conf if conf in _CONF else "low"
    notes = []
    for it in (obj.get("findings") or [])[:20]:
        if not isinstance(it, dict) or not isinstance(it.get("note"), str):
            continue
        try:
            fid = int(it.get("id"))
        except (TypeError, ValueError):
            continue
        c = str(it.get("confidence", "")).lower()
        notes.append({"id": fid, "note": it["note"].strip()[:400],
                      "confidence": c if c in _CONF else "low"})
    out["findings"] = notes
    out["label"] = AI_LABEL
    return True, "", out


_ALLOWED_DRAFT = {"impact", "remediation", "notes"}


def validate_report_draft(obj: Optional[dict]) -> Tuple[bool, str, Dict[str, Any]]:
    """Whitelist validator for AI-drafted impact/remediation text."""
    if not isinstance(obj, dict):
        return False, "not a JSON object", {}
    ok, err, cleaned = _clean(obj, _ALLOWED_DRAFT,
                              {"impact", "remediation"})
    if not ok:
        return False, err, {}
    cleaned.setdefault("notes", "")
    return True, "", cleaned


def validate_overview(obj: Optional[dict]) -> Tuple[bool, str, Dict[str, Any]]:
    """Validator for the full-report overview (Persian narrative, no advice)."""
    if not isinstance(obj, dict):
        return False, "not a JSON object", {}
    ov = obj.get("overview")
    if not isinstance(ov, str) or len(ov.strip()) < 10:
        return False, "missing/empty overview", {}
    conf = str(obj.get("overall_confidence", "")).lower()
    return True, "", {"overview": ov.strip()[:3000],
                       "overall_confidence": conf if conf in _CONF else "low",
                       "label": AI_LABEL}


def validate_group(valid_ids):
    """Return a validator for one finding-group description; ids must be a
    subset of the ids the chunk actually contains."""
    valid = {int(i) for i in valid_ids}

    def _v(obj: Optional[dict]) -> Tuple[bool, str, Dict[str, Any]]:
        if not isinstance(obj, dict):
            return False, "not a JSON object", {}
        title = obj.get("title")
        desc = obj.get("description")
        if not isinstance(title, str) or not title.strip():
            return False, "missing title", {}
        if not isinstance(desc, str) or len(desc.strip()) < 10:
            return False, "missing description", {}
        ids = []
        for i in (obj.get("finding_ids") or []):
            try:
                i = int(i)
            except (TypeError, ValueError):
                continue
            if i in valid and i not in ids:
                ids.append(i)
        conf = str(obj.get("confidence", "")).lower()
        return True, "", {"title": title.strip()[:90],
                           "description": desc.strip()[:900],
                           "finding_ids": ids,
                           "confidence": conf if conf in _CONF else "low"}
    return _v
