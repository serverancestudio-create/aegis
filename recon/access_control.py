"""Active access-control comparison harness (IDOR/BOLA helper).

Enforced constraints:
- explicit active=True AND confirmed_own_accounts=True (CLI flag
  --confirm-own-accounts): ONLY the researcher's own test sessions;
- GET only, per-host rate limited, scope + redirect guards, global
  emergency stop; every request audited;
- compares METADATA only (status, length, body SHA-256). Capped, redacted
  body snippets are recorded as evidence; NO bulk data extraction;
- a difference creates a NEW finding (LOW confidence) for HUMAN review —
  never auto-confirmed.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Dict, List
from urllib.parse import urljoin

from evidence import manager as ev
from security import audit_log
from storage import repositories as repo


@dataclass
class CmpResult:
    url: str
    a_status: int
    b_status: int
    a_len: int
    b_len: int
    same_body: bool
    verdict: str        # identical | role-access-difference | body-difference |
                        # status-difference | error
    detail: str = ""


def _sniff(res):
    body = (res.body or "").encode("utf-8", "ignore")
    return res.status, len(body), hashlib.sha256(body).hexdigest()


def compare(program_id: int, base_url: str, paths: List[str],
            headers_a: Dict[str, str], headers_b: Dict[str, str],
            fetcher, active: bool = False,
            confirmed_own_accounts: bool = False,
            max_paths: int = 20) -> List[CmpResult]:
    if not active:
        raise PermissionError("active mode not enabled (--active)")
    if not confirmed_own_accounts:
        raise PermissionError(
            "requires --confirm-own-accounts: only researcher-owned test "
            "sessions are permitted")
    if not headers_a or not headers_b:
        raise ValueError("both session header sets (A and B) are required")
    out: List[CmpResult] = []
    for p in list(paths)[:max_paths]:
        url = urljoin(base_url, p)
        ra = fetcher.fetch(url, "GET", active=True, extra_headers=headers_a)
        rb = fetcher.fetch(url, "GET", active=True, extra_headers=headers_b)
        if not ra.ok or not rb.ok:
            out.append(CmpResult(url, ra.status, rb.status, 0, 0, False,
                                 "error", ra.blocked or rb.blocked))
            continue
        sa, la, ha = _sniff(ra)
        sb, lb, hb = _sniff(rb)
        same = (ha == hb) and (sa == sb)
        if same:
            verdict, detail = "identical", "both sessions received the same response"
        elif sa == 200 and sb in (401, 403):
            verdict = "role-access-difference"
            detail = (f"A={sa} ({la}B) vs B={sb} ({lb}B): one session is refused "
                      "where the other succeeds — confirm against program "
                      "policy whether this authorization behaviour is intended.")
        elif sa == sb == 200:
            verdict = "body-difference"
            detail = (f"both 200 but content differs ({la}B vs {lb}B) — if a "
                      "session can read data it does not own, this is an "
                      "IDOR/BOLA candidate.")
        else:
            verdict = "status-difference"
            detail = f"A={sa} vs B={sb}"
        ev.add_http_exchange(program_id, None, "GET", url, sa, ra.headers,
                             ra.body[:400], tool="aegis-ac-compare (A)")
        ev.add_http_exchange(program_id, None, "GET", url, sb, rb.headers,
                             rb.body[:400], tool="aegis-ac-compare (B)")
        out.append(CmpResult(url, sa, sb, la, lb, same, verdict, detail))
        if verdict != "identical":
            existing = repo.find_duplicate(program_id, url, "access")
            if not existing:
                repo.add_finding(
                    program_id,
                    title=f"Access-control difference [{verdict}] at {url}",
                    category="access", cwe="CWE-639",
                    owasp="A01:2021-Broken Access Control",
                    source_tool="aegis-ac-compare",
                    component=base_url, location=url,
                    severity="MEDIUM", priority="MEDIUM",
                    confidence="LOW", status="NEW",
                    observed_result=detail,
                    limitations=("active comparison of two researcher-owned "
                                 "sessions; bodies compared by hash only; "
                                 "not yet validated by a human"),
                    not_checked="program-policy authorization intent")
    audit_log.log("access-control",
                  f"program={program_id} compared {len(out)} path(s) with two "
                  "own sessions")
    return out
