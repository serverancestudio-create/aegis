"""Destination Guard: the single gate every outbound request must pass.

v1 policy: only GET and HEAD are permitted (read-only research), no
credentials embedded in URLs, http/https only, and the URL must be in the
program's scope per ScopeManager. Every denial is audit-logged.
"""
from __future__ import annotations

from typing import Callable, Optional
from urllib.parse import urlparse

from scope.manager import Decision, ScopeManager

ALLOWED_METHODS = ("GET", "HEAD")


class DestinationGuard:
    def __init__(self, scope: ScopeManager,
                 audit: Optional[Callable[[str, str], None]] = None):
        self.scope = scope
        self._audit = audit or (lambda *_: None)

    def check(self, url: str, method: str = "GET") -> Decision:
        d = self._do_check(url, method)
        if not d.allowed:
            self._audit("blocked", f"{method} {url} — {d.reason}")
        return d

    def _do_check(self, url: str, method: str) -> Decision:
        m = (method or "GET").upper()
        if m not in ALLOWED_METHODS:
            return Decision(False, f"method {m} not allowed in v1 "
                                   "(only GET/HEAD are permitted)")
        u = urlparse((url or "").strip())
        if u.username or u.password:
            return Decision(False, "credentials embedded in URL are refused")
        return self.scope.check_url(url)
