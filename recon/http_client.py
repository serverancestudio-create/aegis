"""Guarded HTTP fetcher — the ONLY path AEGIS uses to touch the network.

Every request: explicit active-mode flag -> emergency-stop check ->
DestinationGuard -> per-host RateLimiter -> manual redirect handling with
per-hop guard validation -> bounded body read -> audit log entry.
Read-only (GET/HEAD), no stored cookies, no credentials in URLs.
"""
from __future__ import annotations

import ipaddress
import socket
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from scope.destination_guard import DestinationGuard
from scope.rate_limiter import RateLimiter
from scope.redirect_guard import validate_chain
from security.redaction import redact_text

USER_AGENT = "AEGIS/1.0 (authorized bug-bounty research)"


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_public_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (a.is_private or a.is_loopback or a.is_link_local
                or a.is_multicast or a.is_unspecified or a.is_reserved)


@dataclass
class FetchResult:
    ok: bool
    blocked: str = ""
    url: str = ""
    status: int = 0
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    hops: List[str] = field(default_factory=list)
    truncated: bool = False
    header_pairs: List[Tuple[str, str]] = field(default_factory=list)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GuardedFetcher:
    def __init__(self, guard: DestinationGuard, limiter: RateLimiter,
                 audit: Optional[Callable[[str, str], None]] = None,
                 stop_event: Optional[threading.Event] = None,
                 max_bytes: int = 200_000, timeout: float = 10.0,
                 max_hops: int = 5, resolve_check: bool = True):
        self.guard = guard
        self.limiter = limiter
        self._audit = audit or (lambda *_: None)
        self.stop_event = stop_event
        self.max_bytes = max_bytes
        self.timeout = timeout
        self.max_hops = max_hops
        self.resolve_check = resolve_check

    def _dns_ok(self, url: str) -> Optional[str]:
        """post-resolve guard — block hostnames resolving to non-public
        IPs unless the scope explicitly names that IP literal."""
        if not self.resolve_check:
            return None
        host = urlparse(url).hostname or ""
        if not host or _is_ip_literal(host):
            return None
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError as e:
            return f"DNS resolution failed for {host}: {e}"
        bad = sorted({str(i[4][0]) for i in infos
                      if not _is_public_ip(str(i[4][0]))})
        if not bad:
            return None
        scope = getattr(self.guard, "scope", None) or \
            getattr(self.guard, "_scope", None)
        if scope is not None and scope.has_ip_rule(bad):
            return None
        msg = (f"host {host} resolves to non-public IP(s) {bad} "
               "(DNS-rebinding/SSRF guard)")
        self._audit("blocked", msg)
        return f"blocked: {msg}"

    def fetch(self, url: str, method: str = "GET",
              active: bool = False, extra_headers: Optional[Dict[str, str]] = None
              ) -> FetchResult:
        if not active:
            return FetchResult(False, "active mode not enabled "
                                      "(requires explicit --active/approval)")
        from security import emergency
        if emergency.is_set():
            return FetchResult(False, "emergency stop is active")
        if self.stop_event is not None and self.stop_event.is_set():
            return FetchResult(False, "emergency stop is active")
        m = (method or "GET").upper()
        d = self.guard.check(url, m)
        if not d.allowed:
            return FetchResult(False, f"blocked: {d.reason}")
        hops = [url]
        current = url
        opener = urllib.request.build_opener(_NoRedirect())
        for _ in range(self.max_hops + 1):
            host = urlparse(current).hostname or ""
            dns_err = self._dns_ok(current)
            if dns_err:
                return FetchResult(False, dns_err, hops=hops)
            if not self.limiter.acquire(host, cancel=self.stop_event):
                return FetchResult(False, "rate limit wait exceeded")
            hdrs = {"User-Agent": USER_AGENT}
            if extra_headers:
                hdrs.update(extra_headers)   # runtime only; never stored/logged
            req = urllib.request.Request(current, method=m, headers=hdrs)
            try:
                resp = opener.open(req, timeout=self.timeout)
                body = resp.read(self.max_bytes + 1)
                pairs = [(str(k), str(v)) for k, v in resp.headers.items()]
                hdrs = dict(pairs)
                status = getattr(resp, "status", 200)
                truncated = len(body) > self.max_bytes
                self._audit("request", f"{m} {redact_text(current)} -> {status}")
                return FetchResult(True, url=current, status=status,
                                   headers=hdrs, header_pairs=pairs,
                                   body=body[:self.max_bytes].decode(
                                       "utf-8", errors="ignore"),
                                   hops=hops, truncated=truncated)
            except urllib.error.HTTPError as e:
                if e.code in (301, 302, 303, 307, 308):
                    loc = e.headers.get("Location")
                    if not loc:
                        return FetchResult(False, f"HTTP {e.code} without Location")
                    nxt = urljoin(current, loc)
                    hops.append(nxt)
                    ok, why, offending = validate_chain(self.guard, hops)
                    if not ok:
                        self._audit("blocked", f"redirect chain {redact_text(url)}"
                                               f" -> {redact_text(offending)}: {why}")
                        return FetchResult(False, f"redirect blocked: {why}",
                                           hops=hops)
                    current = nxt
                    continue
                body = e.read(self.max_bytes) if e.fp else b""
                self._audit("request", f"{m} {redact_text(current)} -> {e.code}")
                pairs = [(str(k), str(v)) for k, v in e.headers.items()]
                return FetchResult(True, url=current, status=e.code,
                                   headers=dict(pairs), header_pairs=pairs,
                                   body=body.decode("utf-8", errors="ignore"),
                                   hops=hops)
            except Exception as e:
                self._audit("request", f"{m} {redact_text(current)} -> "
                                       f"error {type(e).__name__}")
                return FetchResult(False,
                                   f"request error: {type(e).__name__}: {e}",
                                   hops=hops)
        return FetchResult(False, "too many redirect hops", hops=hops)
