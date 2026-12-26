"""Confidence scoring — transparent, deterministic, never from AI alone."""
from __future__ import annotations


def suggest_confidence(human_reviewed: bool, reproduced: bool,
                       multi_tool: bool, has_evidence: bool) -> str:
    """Published formula (used by the UI and CLI):
    HIGH   -> reproduced with human review and evidence
    MEDIUM -> human review, or (multi-tool + evidence)
    LOW    -> everything else (AI-only or automated output stays LOW)
    """
    if reproduced and human_reviewed and has_evidence:
        return "HIGH"
    if human_reviewed or (multi_tool and has_evidence):
        return "MEDIUM"
    return "LOW"
