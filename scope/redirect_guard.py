"""Redirect Guard: every hop of a redirect chain is re-validated with the
DestinationGuard, so a redirect can never lead outside the scope."""
from __future__ import annotations

from typing import List, Tuple

from scope.destination_guard import DestinationGuard

MAX_HOPS = 5


def validate_chain(guard: DestinationGuard,
                   urls: List[str]) -> Tuple[bool, str, str]:
    """(ok, reason, offending_url) for a list of hop URLs (starting URL
    included). Stops at the first hop the guard refuses."""
    if len(urls) > MAX_HOPS + 1:
        return False, f"too many redirect hops (> {MAX_HOPS})", urls[MAX_HOPS + 1]
    for u in urls:
        d = guard.check(u, "GET")
        if not d.allowed:
            return False, f"redirect target blocked: {d.reason}", u
    return True, "", ""
