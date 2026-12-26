"""Canonical family classification (shared by all source scanners)."""
from __future__ import annotations

import re

from core.models import FAMILY_CWE, FAMILY_OWASP, FAMILY_SEVERITY

_RULE_PREFIX_FAMILY = [
    ("rce", "rce"), ("cmdi", "cmdi"), ("sqli", "sqli"),
    ("deser", "deserialization"), ("secret", "secret"), ("xss", "xss"),
    ("traversal", "traversal"), ("config", "config"), ("crypto", "crypto"),
    ("dep-", "dependency"),
]

_BANDIT_FAMILY = {
    "B602": "cmdi", "B605": "cmdi", "B609": "cmdi",
    "B608": "sqli",
    "B301": "deserialization", "B506": "deserialization", "B307": "rce",
    "B105": "secret", "B106": "secret", "B107": "secret",
    "B303": "crypto", "B324": "crypto", "B305": "crypto", "B317": "crypto",
    "B318": "crypto",
    "B101": "other", "B102": "other",
}

_MSG_PATTERNS = [
    (re.compile(r"sql injection|injection into sql|sql_statement|execute\(", re.I), "sqli"),
    (re.compile(r"shell=true|command injection|os\.system|starts a shell", re.I), "cmdi"),
    (re.compile(r"\beval\b|\bexec\(|code injection|pickle\.load|yaml\.load|"
                r"unsafe deserializ|deserialization", re.I), "rce"),
    (re.compile(r"hardcoded|password|secret|api[_ ]?key|token", re.I), "secret"),
    (re.compile(r"xss|innerhtml|cross.?site", re.I), "xss"),
    (re.compile(r"path traversal|directory traversal", re.I), "traversal"),
    (re.compile(r"weak (hash|crypto|random)|md5|sha1|\bdes\b", re.I), "crypto"),
    (re.compile(r"debug\s*=\s*true|verify\s*=\s*false|certificate", re.I), "config"),
    (re.compile(r"vulnerab|cve-|outdated (package|dependency)", re.I), "dependency"),
    (re.compile(r"buffer overflow|overflows|statically-sized arrays|"
                r"bounds check|strcpy|sprintf|gets\b", re.I), "memory"),
]


def family_of(rule: str, message: str, tool: str = "") -> str:
    r = (rule or "").lower()
    tokens = set(r.replace("_", "-").split("-"))
    for prefix, fam in _RULE_PREFIX_FAMILY:
        p = prefix.rstrip("-")
        if r.startswith(prefix) or p in tokens:
            return fam
    if tool == "bandit" and r.upper() in _BANDIT_FAMILY:
        return _BANDIT_FAMILY[r.upper()]
    if tool == "gitleaks":
        return "secret"
    for rx, fam in _MSG_PATTERNS:
        if rx.search(message or ""):
            return fam
    return "other"


def apply_family_defaults(f) -> None:
    """Set canonical severity/CWE/OWASP for known families; keep tool values
    for 'other'."""
    fam = getattr(f, "family", "other")
    if fam in FAMILY_SEVERITY and fam != "other":
        f.severity = FAMILY_SEVERITY[fam]
    if not getattr(f, "cwe", "") and fam in FAMILY_CWE:
        f.cwe = FAMILY_CWE[fam]
    try:
        f.owasp = FAMILY_OWASP.get(fam, "")
    except Exception:
        pass
    return f
