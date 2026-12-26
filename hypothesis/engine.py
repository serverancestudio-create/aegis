"""Hypothesis Engine — converts findings into precise, testable, bounded
hypotheses. Template-based (deterministic); AI-drafted hypotheses enter the
same table as DRAFT and are labeled created_by='ai'. NOTHING is executed:
every proposed test needs explicit human approval first.
"""
from __future__ import annotations

from typing import Dict, List

from security import audit_log
from storage import repositories as repo

_COMMON_RISK = ("low — read-only, bounded, non-destructive; stop immediately "
                "if real user data appears")
_COMMON_AUTH = ("explicit program authorization for this asset + separate "
                "human approval for the active test; researcher-owned test "
                "account and synthetic data only; respect rate limits")
_COMMON_REFUTE = ("no observable difference from the baseline, or the code "
                  "path shows the input is neutralized")


def _base(f: dict) -> dict:
    return {
        "category": (f.get("category") or "other").lower(),
        "confidence": "LOW",
        "risk": _COMMON_RISK,
        "authorization_needed": _COMMON_AUTH,
        "preconditions": ("The flagged input is reachable at runtime by an "
                          "attacker-controllable value; the asset is inside "
                          "program scope."),
    }


def _sqli(f, loc, tool, title):
    return dict(_base(f),
                title=f"SQL injection at {loc}",
                logic=f"Static tool(s) {tool} flagged string-built SQL ({title}). "
                      "If the query input is user-reachable, SQL injection may be possible.",
                proposed_test="Send ONE benign request replacing the target input with a "
                              "single quote ('). Do NOT extract data, stack queries, or "
                              "use automated injection tools.",
                expected_result="Database error or a different result vs. baseline.",
                refuting_result="Identical behavior to baseline and parameterized "
                                "query confirmed in code.")


def _cmdi(f, loc, tool, title):
    return dict(_base(f),
                title=f"Command injection at {loc}",
                logic=f"Static tool(s) {tool} flagged shell execution with dynamic "
                      f"input ({title}).",
                proposed_test="ONLY if policy allows active input testing: submit a "
                              "harmless fixed marker in your own test context and observe "
                              "output. Never run destructive commands.",
                expected_result="Marker content reflected in output means possible "
                                "command execution.",
                refuting_result="Input is safely quoted/whitelisted or not "
                                "attacker-reachable.")


def _rce(f, loc, tool, title):
    return dict(_base(f),
                title=f"Code execution risk at {loc}",
                logic=f"Static tool(s) {tool} flagged eval/exec/pickle/yaml with "
                      f"potentially dynamic data ({title}).",
                proposed_test="Prefer static confirmation: trace whether attacker-"
                              "controlled data reaches the sink. Active verification "
                              "needs explicit approval and must be non-destructive.",
                expected_result="Dynamic data reaches the sink without sanitization.",
                refuting_result="Sink only receives hardcoded/validated data, or "
                                "safe_load/ast.literal_eval is used.")


def _secret(f, loc, tool, title):
    return dict(_base(f),
                title=f"Hardcoded credential at {loc} — exposure review",
                logic=f"Static tool(s) {tool} flagged a credential-like literal "
                      f"({title}). Do NOT test the credential against any service.",
                preconditions="The artifact is accessible to parties who should not "
                              "have the credential.",
                proposed_test="Local review only: confirm the value is committed/"
                              "embedded and reachable in the distributed artifact.",
                expected_result="A real credential is embedded in a distributed artifact.",
                refuting_result="The value is a placeholder/example, or the artifact "
                                "is never shared.")


def _xss(f, loc, tool, title):
    return dict(_base(f),
                title=f"Cross-site scripting at {loc}",
                logic=f"Static tool(s) {tool} flagged a potential XSS sink ({title}).",
                proposed_test="Using ONLY your own test account, submit a harmless "
                              "non-executing marker and observe whether it is reflected "
                              "unescaped. No script execution.",
                expected_result="Marker returned unescaped in an HTML context.",
                refuting_result="Output is encoded/escaped or the sink is not "
                                "attacker-reachable.")


def _traversal(f, loc, tool, title):
    return dict(_base(f),
                title=f"Path traversal at {loc}",
                logic=f"Static tool(s) {tool} flagged path handling ({title}).",
                proposed_test="Request a benign out-of-directory path for a "
                              "NON-sensitive file within scope; never target system secrets.",
                expected_result="File outside the intended directory is returned.",
                refuting_result="Path is normalized/allow-listed or request rejected.")


def _crypto(f, loc, tool, title):
    return dict(_base(f),
                title=f"Weak cryptography at {loc}",
                logic=f"Static tool(s) {tool} flagged a weak hash/cipher ({title}).",
                proposed_test="No active test: review whether the weak primitive "
                              "protects sensitive data (e.g. password hashes).",
                expected_result="Weak primitive used for security purposes.",
                refuting_result="Primitive used only for non-security checksums.")


def _config(f, loc, tool, title):
    return dict(_base(f),
                title=f"Configuration issue at {loc}",
                logic=f"Static tool(s) {tool} flagged a risky configuration ({title}).",
                proposed_test="Verify statically whether the risky option is enabled "
                              "in deployment; do not probe beyond allowed checks.",
                expected_result="Risky option active in the deployed target.",
                refuting_result="Option disabled in deployment or hardened.")


def _dependency(f, loc, tool, title):
    return dict(_base(f),
                title=f"Vulnerable dependency at {loc}",
                logic=f"Scanner reported a known-vulnerable component ({title}).",
                proposed_test="Verify the installed version matches the vulnerable "
                              "range and whether the vulnerable function is reachable. "
                              "No exploitation.",
                expected_result="Vulnerable version deployed and reachable.",
                refuting_result="Version not deployed, or vulnerable path unreachable.")


def _default(f, loc, tool, title):
    return dict(_base(f),
                title=f"Manual review required at {loc}",
                logic=f"Scanner output ({title}) needs human triage before any test "
                      "is proposed.",
                proposed_test="Review the flagged code path manually; refine into a "
                              "specific hypothesis.",
                expected_result="A concrete, testable behavior difference is identified.",
                refuting_result=_COMMON_REFUTE)


_TEMPLATES = {"sqli": _sqli, "cmdi": _cmdi, "rce": _rce,
              "deserialization": _rce, "secret": _secret, "xss": _xss,
              "traversal": _traversal, "crypto": _crypto, "config": _config,
              "dependency": _dependency}


def templates_for(f: dict) -> List[Dict[str, str]]:
    loc = f.get("location") or "(unknown location)"
    tool = f.get("source_tool") or "(unknown tool)"
    title = f.get("title") or loc
    fn = _TEMPLATES.get((f.get("category") or "other").lower(), _default)
    return [fn(f, loc, tool, title)]


def generate_for_finding(program_id: int, finding_id: int) -> int:
    f = repo.get_finding(finding_id)
    if not f:
        return 0
    n = 0
    for t in templates_for(f):
        repo.add_hypothesis(
            program_id, finding_id=finding_id, title=t["title"],
            category=t["category"], basis=f"finding #{finding_id}: {f['title']}",
            logic=t["logic"], preconditions=t["preconditions"],
            proposed_test=t["proposed_test"], risk=t["risk"],
            authorization_needed=t["authorization_needed"],
            expected_result=t["expected_result"],
            refuting_result=t["refuting_result"], status="DRAFT",
            confidence=t.get("confidence", "LOW"), created_by="template")
        n += 1
    audit_log.log("hypothesis", f"generated {n} hypothesis(es) for finding {finding_id}")
    return n


def decide(hypothesis_id: int, approve: bool, human: bool):
    """Approve/reject a hypothesis — strictly a human decision."""
    if not human:
        return False, "hypothesis decisions require an explicit human decision"
    h = repo.get_hypothesis(hypothesis_id)
    if not h:
        return False, "hypothesis not found"
    new = "APPROVED" if approve else "REJECTED"
    repo.update_hypothesis(hypothesis_id, status=new, reviewed_by_human=1)
    audit_log.log("hypothesis", f"hypothesis {hypothesis_id} -> {new} (human)")
    return True, ""
