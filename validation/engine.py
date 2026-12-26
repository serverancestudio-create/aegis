"""Validation workflow: guarded status transitions.

Rule: AI can never confirm anything. Every impactful status change
(REPRODUCED, CONFIRMED, FALSE_POSITIVE, DUPLICATE, SUBMITTED, ACCEPTED,
INFORMATIVE, REJECTED, RESOLVED, NOT_REPRODUCED) requires `human=True`.
"""
from __future__ import annotations

from typing import Tuple

from core.models import FindingStatus as S
from security import audit_log
from storage import repositories as repo

TRANSITIONS = {
    S.NEW: {S.NEEDS_REVIEW, S.HYPOTHESIS, S.FALSE_POSITIVE, S.DUPLICATE},
    S.NEEDS_REVIEW: {S.HYPOTHESIS, S.CONFIRMED, S.FALSE_POSITIVE,
                     S.DUPLICATE, S.REJECTED},
    S.HYPOTHESIS: {S.READY_FOR_TEST, S.NEEDS_REVIEW, S.REJECTED},
    S.READY_FOR_TEST: {S.REPRODUCED, S.NOT_REPRODUCED, S.NEEDS_REVIEW},
    S.REPRODUCED: {S.CONFIRMED, S.NOT_REPRODUCED, S.NEEDS_REVIEW},
    S.NOT_REPRODUCED: {S.NEEDS_REVIEW, S.FALSE_POSITIVE, S.READY_FOR_TEST},
    S.CONFIRMED: {S.REPORT_DRAFTED, S.NEEDS_REVIEW},
    S.REPORT_DRAFTED: {S.SUBMITTED, S.CONFIRMED},
    S.SUBMITTED: {S.ACCEPTED, S.INFORMATIVE, S.REJECTED, S.RESOLVED},
    S.ACCEPTED: {S.RESOLVED},
    S.INFORMATIVE: {S.RESOLVED},
    S.REJECTED: {S.RESOLVED},
    S.RESOLVED: set(),
    S.FALSE_POSITIVE: {S.NEEDS_REVIEW},
    S.DUPLICATE: set(),
}

HUMAN_ONLY = {
    S.REPRODUCED, S.NOT_REPRODUCED, S.CONFIRMED, S.FALSE_POSITIVE,
    S.DUPLICATE, S.SUBMITTED, S.ACCEPTED, S.INFORMATIVE, S.REJECTED,
    S.RESOLVED,
}


def can_transition(src: str, dst: str, human: bool) -> Tuple[bool, str]:
    try:
        s = S(src)
        d = S(dst)
    except ValueError:
        return False, "unknown status"
    if d not in TRANSITIONS.get(s, set()):
        return False, f"transition {s.value} -> {d.value} is not allowed"
    if d in HUMAN_ONLY and not human:
        return False, (f"status change to {d.value} requires an explicit "
                       "human decision (AI may never do this)")
    return True, ""


def set_status(finding_id: int, dst: str, human: bool = False,
               extra: dict | None = None) -> Tuple[bool, str]:
    f = repo.get_finding(finding_id)
    if not f:
        return False, f"finding {finding_id} not found"
    ok, why = can_transition(f["status"], dst, human)
    if not ok:
        return False, why
    updates = {"status": str(dst).upper()}
    if human:
        updates["reviewed_by_human"] = 1
    if extra:
        updates.update(extra)
    repo.update_finding(finding_id, **updates)
    audit_log.log("status", f"finding {finding_id}: {f['status']} -> "
                            f"{updates['status']} (human={human})")
    return True, ""
