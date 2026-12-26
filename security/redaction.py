"""Secret redaction: no token/cookie/password may reach logs, reports, DB
previews or the local AI prompt in clear text."""
from __future__ import annotations

import re
from typing import Dict

_PATTERNS = [
    # PEM private-key blocks (multiline)
    (re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----.*?"
                r"-----END [A-Z ]+PRIVATE KEY-----", re.S),
     lambda m: "[REDACTED PRIVATE KEY]"),
    # JWTs
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\."
                r"[A-Za-z0-9_-]{4,}\b"), lambda m: "[REDACTED JWT]"),
    # provider tokens (GitHub / Slack / Stripe / OpenAI-style)
    (re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
     lambda m: "[REDACTED GH TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
     lambda m: "[REDACTED GH TOKEN]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
     lambda m: "[REDACTED SLACK TOKEN]"),
    (re.compile(r"\b(sk|rk)_(live|test)_[A-Za-z0-9]{10,}\b"),
     lambda m: "[REDACTED STRIPE KEY]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
     lambda m: "[REDACTED API KEY]"),
    # long hex strings (generic keys/hashes with secret entropy)
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), lambda m: "[REDACTED HEX KEY]"),
    # Authorization: Bearer/Basic <token>
    (re.compile(r"(?i)\b(authorization)\s*[:=]\s*((?:bearer|basic|token)\s+)?"
                r"([A-Za-z0-9._~+/=-]{6,})"),
     lambda m: f"{m.group(1)}: [REDACTED]"),
    # named key=value / key: value pairs
    (re.compile(r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|"
                r"auth[_-]?token|token|session(?:id)?|cookie)\b"
                r"\s*[:=]\s*['\"]?([^\s'\"&,;]{4,})"),
     lambda m: f"{m.group(1)}=[REDACTED]"),
    # credential-like identifiers (AWS_SECRET_ACCESS_KEY, DB_PASSWORD, ...)
    (re.compile(r"(?i)\b[A-Za-z0-9_]*(?:password|passwd|pwd|secret|"
                r"api[_-]?key|access[_-]?key|auth[_-]?token|private[_-]?key|"
                r"token)[A-Za-z0-9_]*\s*[:=]\s*['\"]?([^\s'\"&,;]{4,})"),
     lambda m: "[REDACTED CREDENTIAL]"),
    # long base64-style tokens (AWS secret access keys etc.)
    (re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b"),
     lambda m: "[REDACTED TOKEN]"),
    # cookie header value
    (re.compile(r"(?i)\b(cookie|set-cookie)\s*:\s*([^\r\n;]+)"),
     lambda m: f"{m.group(1)}: [REDACTED]"),
    # AWS access key ids
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), lambda m: "AKIA[REDACTED]"),
]

_MASK_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key",
                 "proxy-authorization"}


def mask_secret(v: str) -> str:
    s = (v or "").strip()
    if len(s) <= 6:
        return "***"
    return s[:4] + "…" + f"({len(s)} chars)"


def redact_text(text: str) -> str:
    out = text or ""
    for rx, rep in _PATTERNS:
        out = rx.sub(rep, out)
    return out


def redact_headers(headers: Dict[str, str]) -> Dict[str, str]:
    out = {}
    for k, v in (headers or {}).items():
        out[k] = "[REDACTED]" if k.lower() in _MASK_HEADERS else redact_text(str(v))
    return out
