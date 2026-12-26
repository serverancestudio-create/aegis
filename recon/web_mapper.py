"""Bounded, guarded web mapper: BFS crawl with strict limits.

- requires active=True (explicit researcher approval)
- every fetch goes through GuardedFetcher (scope+rate+audit)
- discovered links outside scope are recorded as skipped, never fetched
- records assets (hosts) and endpoints (path+method+query params)
"""
from __future__ import annotations

from collections import deque
from html.parser import HTMLParser
from typing import Dict, List, Optional
from urllib.parse import parse_qs, urljoin, urlparse

from recon.http_client import GuardedFetcher
from security import audit_log
from storage import repositories as repo


class _Extractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: List[str] = []
        self.forms: List[Dict] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag in ("a", "link") and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.links.append(a["src"])
        elif tag == "form":
            self.forms.append({"action": a.get("action", ""),
                               "method": (a.get("method") or "GET").upper(),
                               "inputs": []})
        elif tag in ("input", "select", "textarea") and self.forms:
            name = a.get("name")
            if name:
                self.forms[-1]["inputs"].append(name)


def _record_endpoint(program_id: int, method: str, url: str,
                     params: Optional[List[str]] = None, source: str = "web-crawler"):
    u = urlparse(url)
    path = u.path or "/"
    qp = list(parse_qs(u.query).keys())
    repo.add_endpoint(program_id, method, path,
                      params=sorted(set((params or []) + qp)),
                      source=source)


def crawl(program_id: int, start_url: str, fetcher: GuardedFetcher,
          active: bool, max_pages: int = 10, max_depth: int = 2,
          stop_event=None, save_evidence: bool = False) -> Dict:
    """BFS crawl. Returns summary dict. Never raises on blocked targets."""
    if not active:
        return {"ok": False, "error": "active mode not enabled"}
    seen, queue = set(), deque([(start_url, 0)])
    fetched = skipped_offscope = 0
    forms_found = 0
    errors: List[str] = []
    scope = fetcher.guard.scope
    while queue and fetched < max_pages:
        if stop_event is not None and stop_event.is_set():
            break
        url, depth = queue.popleft()
        if url in seen:
            continue
        seen.add(url)
        if not scope.check_url(url).allowed:
            skipped_offscope += 1
            continue
        res = fetcher.fetch(url, "GET", active=True)
        if not res.ok:
            errors.append(f"{url}: {res.blocked}")
            continue
        fetched += 1
        host = urlparse(url).hostname or ""
        repo.add_asset(program_id, "host", host, source="web-crawler",
                       method="http-fetch")
        if save_evidence:
            from evidence import manager as ev
            ev.add_http_exchange(program_id, None, "GET", res.url, res.status,
                                 res.headers, res.body[:1000], tool="aegis")
        if (res.headers.get("Content-Type", "") or "").startswith("text/html"):
            px = _Extractor()
            try:
                px.feed(res.body)
            except Exception:
                pass
            _record_endpoint(program_id, "GET", url)
            for href in px.links:
                nxt = urljoin(url, href)
                if urlparse(nxt).scheme in ("http", "https") \
                        and nxt not in seen and depth < max_depth:
                    if scope.check_url(nxt).allowed:
                        queue.append((nxt, depth + 1))
                    else:
                        skipped_offscope += 1
            for form in px.forms:
                action = urljoin(url, form["action"] or url)
                if scope.check_url(action).allowed:
                    _record_endpoint(program_id, form["method"], action,
                                     params=form["inputs"])
                    forms_found += 1
                else:
                    skipped_offscope += 1
    summary = {"ok": True, "pages_fetched": fetched,
               "endpoints_recorded": len(repo.list_endpoints(program_id)),
               "forms_found": forms_found,
               "skipped_offscope": skipped_offscope,
               "errors": errors[:10],
               "max_pages": max_pages, "max_depth": max_depth}
    audit_log.log("recon", f"web crawl program={program_id} start={start_url} "
                           f"pages={fetched} skipped_offscope={skipped_offscope}")
    return summary
