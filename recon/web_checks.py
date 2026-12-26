"""Passive response analysis for authorized web checks.

Analyzes ONE already-fetched response: security headers, cookie flags,
version disclosure, technology fingerprint. Makes NO requests itself.
"""
from __future__ import annotations

import re
from typing import List, Tuple
from urllib.parse import urlparse

from core.models import Severity
from scanners.base import ScannerFinding

_GENERATOR_RX = re.compile(r'<meta[^>]+name=["\']generator["\'][^>]+'
                           r'content=["\']([^"\']+)', re.I)
_COOKIE_TECHS = [("PHPSESSID", "PHP"), ("JSESSIONID", "Java"),
                 ("csrftoken", "Django"), ("laravel_session", "Laravel"),
                 ("connect.sid", "Express")]


def _cookie_lines(headers: dict, header_pairs=None) -> List[str]:
    out = []
    if header_pairs:
        # list-of-tuples keeps duplicate Set-Cookie headers
        for k, v in header_pairs:
            if str(k).lower() == "set-cookie":
                out.extend(part.strip() for part in str(v).split("\n")
                           if part.strip())
        return out
    for k, v in headers.items():
        if k.lower() == "set-cookie":
            out.extend(part.strip() for part in str(v).split("\n") if part.strip())
    return out


def analyze(url: str, status: int, headers: dict,
            body: str = "", header_pairs=None) -> List[ScannerFinding]:
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    https = urlparse(url).scheme == "https"
    ctype = h.get("content-type", "")
    is_html = "text/html" in ctype.lower()
    findings: List[ScannerFinding] = []

    def add(rule, family, sev, cwe, msg):
        findings.append(ScannerFinding(
            tool="aegis-webcheck", rule=rule, family=family, file=url,
            line=0, severity=sev, cwe=cwe, confidence="MEDIUM",
            evidence=msg[:200], message=msg))

    if https and "strict-transport-security" not in h:
        add("missing-hsts", "config", Severity.LOW, "CWE-319",
            "Strict-Transport-Security header is missing (https target).")
    if "x-content-type-options" not in h:
        add("missing-nosniff", "config", Severity.LOW, "CWE-693",
            "X-Content-Type-Options: nosniff header is missing.")
    if is_html and "content-security-policy" not in h:
        add("missing-csp", "config", Severity.LOW, "CWE-693",
            "Content-Security-Policy header is missing on an HTML response.")
    csp = h.get("content-security-policy", "")
    if is_html and "x-frame-options" not in h \
            and "frame-ancestors" not in csp:
        add("missing-frame-protection", "config", Severity.LOW, "CWE-1021",
            "No clickjacking protection (X-Frame-Options / "
            "CSP frame-ancestors) on an HTML response.")
    if "referrer-policy" not in h:
        add("missing-referrer-policy", "config", Severity.INFO, "CWE-200",
            "Referrer-Policy header is missing.")
    if "permissions-policy" not in h:
        add("missing-permissions-policy", "config", Severity.INFO, "CWE-200",
            "Permissions-Policy header is missing.")
    if h.get("access-control-allow-origin") == "*":
        creds = h.get("access-control-allow-credentials", "").lower() == "true"
        add("cors-wildcard", "config",
            Severity.MEDIUM if creds else Severity.LOW, "CWE-942",
            "Access-Control-Allow-Origin is '*'"
            + (" together with credentials=true!" if creds else "."))
    for ck in _cookie_lines(headers or {}, header_pairs):
        missing = [flag for flag in ("Secure", "HttpOnly", "SameSite")
                   if flag.lower() not in ck.lower()]
        if missing:
            name = ck.split("=", 1)[0].strip()[:40]
            add(f"cookie-flags-{name}", "config", Severity.MEDIUM, "CWE-614",
                f"Set-Cookie '{name}' lacks: {', '.join(missing)}.")
    for hdr in ("server", "x-powered-by"):
        if h.get(hdr):
            add(f"{hdr}-disclosure", "other", Severity.INFO, "CWE-200",
                f"Response discloses {hdr}: {h[hdr][:60]}")
    return findings


def fingerprint(headers: dict, body: str = "",
                header_pairs=None) -> List[Tuple[str, str]]:
    """Return [(tech_name, evidence)] observed in a response."""
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    techs: List[Tuple[str, str]] = []
    if h.get("server"):
        techs.append((h["server"].split("/")[0][:30],
                      f"Server header: {h['server'][:60]}"))
    if h.get("x-powered-by"):
        techs.append((h["x-powered-by"][:30],
                      f"X-Powered-By: {h['x-powered-by'][:60]}"))
    m = _GENERATOR_RX.search(body or "")
    if m:
        techs.append((m.group(1)[:30], "meta generator tag"))
    for ck in _cookie_lines(headers or {}, header_pairs):
        for needle, name in _COOKIE_TECHS:
            if needle.lower() in ck.lower():
                techs.append((name, f"cookie: {needle}"))
    seen, out = set(), []
    for name, ev in techs:
        if name not in seen:
            seen.add(name)
            out.append((name, ev))
    return out
