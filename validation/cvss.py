"""CVSS v3.1 base-score calculator (auxiliary severity framework).

Scores are advisory: bug-bounty program rules always take precedence.
"""
from __future__ import annotations

import math
from typing import Tuple

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR = {
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},   # scope unchanged
    "C": {"N": 0.85, "L": 0.68, "H": 0.50},   # scope changed
}


def _roundup(x: float) -> float:
    return math.ceil(round(x, 6) * 10) / 10


def parse_vector(vector: str) -> dict:
    v = (vector or "").strip()
    if v.upper().startswith("CVSS:3."):
        v = v.split("/", 1)[1] if "/" in v else ""
    out = {}
    for part in v.split("/"):
        if ":" not in part:
            continue
        k, val = part.split(":", 1)
        out[k.strip().upper()] = val.strip().upper()
    return out


def score(vector: str) -> Tuple[bool, float, str]:
    """(ok, base_score, error_or_'') for a CVSS v3.1 base vector."""
    m = parse_vector(vector)
    need = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
    missing = [k for k in need if k not in m]
    if missing:
        return False, 0.0, f"missing metrics: {','.join(missing)}"
    try:
        scope = m["S"] if m["S"] in ("U", "C") else "U"
        av, ac, ui = _AV[m["AV"]], _AC[m["AC"]], _UI[m["UI"]]
        pr = _PR[scope][m["PR"]]
        c, i, a = _CIA[m["C"]], _CIA[m["I"]], _CIA[m["A"]]
    except KeyError as e:
        return False, 0.0, f"invalid metric value: {e}"
    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploit = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return True, 0.0, ""
    if scope == "U":
        val = min(impact + exploit, 10.0)
    else:
        val = min(1.08 * (impact + exploit), 10.0)
    return True, _roundup(val), ""


def severity_from_score(s: float) -> str:
    if s >= 9.0:
        return "CRITICAL"
    if s >= 7.0:
        return "HIGH"
    if s >= 4.0:
        return "MEDIUM"
    if s >= 0.1:
        return "LOW"
    return "INFO"
