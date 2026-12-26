"""Scope Manager: decides whether a destination is inside the authorized scope.

Pattern forms (kept deliberately simple and explicit):
  example.com            exact host (any http/https scheme & port)
  *.example.com          subdomains ONLY (apex is NOT matched — list it too)
  https://example.com/p  scheme + host + path-prefix (https only)
Excludes always win. Empty include set = deny everything.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import List
from urllib.parse import urlparse


@dataclass
class ScopeRule:
    id: int
    pattern: str
    kind: str          # 'include' | 'exclude'
    note: str = ""


@dataclass
class Decision:
    allowed: bool
    reason: str
    rule: str = ""


def _host_of(pat: str):
    """Return (scheme|None, host, path|None) for a scope pattern."""
    p = pat.strip().lower()
    if "://" in p:
        u = urlparse(p)
        return u.scheme, (u.hostname or ""), (u.path or "/")
    return None, p.rstrip("."), None


def match_pattern(pattern: str, url: str) -> bool:
    """Pure matcher: does `url` fall under one scope pattern?"""
    u = urlparse((url or "").strip())
    if u.scheme not in ("http", "https"):
        return False
    host = (u.hostname or "").lower().rstrip(".")
    if not host:
        return False
    pscheme, phost, ppath = _host_of(pattern)
    if not phost:
        return False
    if pscheme is not None:
        if pscheme != u.scheme:
            return False
    if phost.startswith("*."):
        base = phost[2:]
        if not host.endswith("." + base):
            return False
    else:
        if host != phost:
            return False
    if ppath is not None:
        upath = u.path or "/"
        if not (upath == ppath or upath.startswith(ppath)):
            return False
    return True


class ScopeManager:
    def __init__(self, rules: List[ScopeRule]):
        self.includes = [r for r in rules if r.kind == "include"]
        self.excludes = [r for r in rules if r.kind == "exclude"]

    def has_ip_rule(self, ips) -> bool:
        """True if an include rule literally names one of these IP literals
        (explicit opt-in for private/loopback destinations — DNS guard)."""
        want = {str(ip).lower() for ip in ips}
        for inc in self.includes:
            _, phost, _ = _host_of(inc.pattern)
            if phost in want:
                return True
        return False

    def check_url(self, url: str) -> Decision:
        u = urlparse((url or "").strip())
        if u.scheme not in ("http", "https"):
            return Decision(False, "unsupported or missing scheme "
                                   "(only http/https are allowed)")
        if not u.hostname:
            return Decision(False, "URL has no host")
        for ex in self.excludes:
            if match_pattern(ex.pattern, url):
                return Decision(False, f"out of scope (exclude rule: {ex.pattern})",
                                ex.pattern)
        if not self.includes:
            return Decision(False, "no in-scope rules defined — refusing "
                                   "all destinations")
        for inc in self.includes:
            if match_pattern(inc.pattern, url):
                return Decision(True, f"in scope (rule: {inc.pattern})",
                                inc.pattern)
        return Decision(False, "destination is not in the authorized scope")
