"""Shared enums and constants (severity, statuses, families, CWEs)."""
from __future__ import annotations

from enum import Enum


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @classmethod
    def parse(cls, v) -> "Severity":
        s = str(v or "").strip().upper()
        s = {"ERROR": "HIGH", "WARNING": "MEDIUM", "WARN": "MEDIUM",
             "UNKNOWN": "INFO", "NEGLIGIBLE": "INFO", "": "INFO"}.get(s, s)
        return cls.__members__.get(s, cls.INFO)


SEVERITY_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1,
                  Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}


class FindingStatus(str, Enum):
    NEW = "NEW"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    HYPOTHESIS = "HYPOTHESIS"
    READY_FOR_TEST = "READY_FOR_TEST"
    REPRODUCED = "REPRODUCED"
    NOT_REPRODUCED = "NOT_REPRODUCED"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    DUPLICATE = "DUPLICATE"
    CONFIRMED = "CONFIRMED"
    REPORT_DRAFTED = "REPORT_DRAFTED"
    SUBMITTED = "SUBMITTED"
    ACCEPTED = "ACCEPTED"
    INFORMATIVE = "INFORMATIVE"
    REJECTED = "REJECTED"
    RESOLVED = "RESOLVED"


class HypothesisStatus(str, Enum):
    DRAFT = "DRAFT"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    APPROVED = "APPROVED"
    TESTED = "TESTED"
    REJECTED = "REJECTED"


class EvidenceKind(str, Enum):
    NOTE = "note"
    REQUEST_RESPONSE = "request_response"
    FILE = "file"
    SCREENSHOT = "screenshot"


# canonical family -> severity / CWE (consistent across tools)
FAMILY_SEVERITY = {
    "rce": Severity.CRITICAL, "cmdi": Severity.HIGH, "sqli": Severity.HIGH,
    "deserialization": Severity.HIGH, "secret": Severity.HIGH,
    "xss": Severity.MEDIUM, "traversal": Severity.MEDIUM,
    "config": Severity.MEDIUM, "dependency": Severity.MEDIUM,
    "crypto": Severity.LOW, "other": Severity.INFO,
}

FAMILY_CWE = {
    "rce": "CWE-94", "cmdi": "CWE-78", "sqli": "CWE-89",
    "deserialization": "CWE-502", "secret": "CWE-798", "xss": "CWE-79",  # nosec B105 - CWE lookup table, not a credential
    "traversal": "CWE-22", "dependency": "CWE-1395", "crypto": "CWE-327",
    "memory": "CWE-120", "config": "CWE-16",
}

# OWASP Top 10:2021 mapping (helpful, not authoritative)
FAMILY_OWASP = {
    "sqli": "A03:2021-Injection", "cmdi": "A03:2021-Injection",
    "rce": "A03:2021-Injection", "xss": "A03:2021-Injection",
    "deserialization": "A08:2021-Software and Data Integrity Failures",
    "secret": "A07:2021-Identification and Authentication Failures",  # nosec B105 - OWASP lookup table, not a credential
    "traversal": "A01:2021-Broken Access Control",
    "config": "A05:2021-Security Misconfiguration",
    "dependency": "A06:2021-Vulnerable and Outdated Components",
    "crypto": "A02:2021-Cryptographic Failures",
}
