"""Regression tests for defects found by the independent QA audit."""
import os
import tempfile
import unittest

os.environ.setdefault("AEGIS_DATA_DIR", tempfile.mkdtemp(prefix="aegis-qa-"))
os.environ.setdefault("AEGIS_CONFIG_DIR", tempfile.mkdtemp(prefix="aegis-qac-"))

from core import check_run, finding_model as FM  # noqa: E402
from security.redaction import redact_text  # noqa: E402


def E(**kw):
    base = {"id": 1, "tool": "brakeman", "rule": "EOLRails",
            "family": "rails", "severity": "LOW", "file": "Gemfile",
            "line": 2, "cwe": "", "confidence": "MEDIUM",
            "message": "Rails version is EOL", "evidence": ""}
    base.update(kw)
    return base


class TestQAFixes(unittest.TestCase):
    def test_redaction_identifier_credentials(self):
        s = 'AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'
        self.assertNotIn("wJalrXUtnFEMI", redact_text(s))
        s2 = "Possible hardcoded password: 'sup3rs3cretpass'"
        self.assertNotIn("sup3rs3cretpass", redact_text(s2))
        s3 = "DB_PASSWORD = \"sup3rs3cretpass-EXAMPLE\""
        self.assertNotIn("sup3rs3cretpass", redact_text(s3))

    def test_eol_advisory_not_false_positive(self):
        fs = FM.normalize([E()], "proj", "code", "t")
        FM.validate(fs, root=tempfile.mkdtemp(), mode="code")
        self.assertNotEqual(fs[0]["verification"]["status"], "false_positive")

    def test_raw_report_is_redacted(self):
        entries = [{"id": 1, "tool": "bandit", "rule": "B105",
                    "family": "secret", "severity": "HIGH",
                    "file": "leak.py", "line": 3, "cwe": "CWE-798",
                    "confidence": "MEDIUM",
                    "message": "Possible hardcoded password: 'sup3rs3cretpass'",
                    "evidence": "DB_PASSWORD = \"sup3rs3cretpass-EXAMPLE\""}]
        per_tool = [{"tool": "bandit", "state": "CHECKED",
                     "version": "1.9", "reason": "", "findings": []}]
        md = check_run.build_raw_markdown("x", per_tool, entries)
        self.assertNotIn("sup3rs3cretpass", md)
        self.assertIn("REDACTED", md)

    def test_new_dockerfile_secret_rule_bundled(self):
        p = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                         "scanners", "rules", "semgrep-local.yml")
        self.assertIn("config-secret-env-assignment", open(p, encoding="utf-8").read())


if __name__ == "__main__":
    unittest.main()


class TestAIRedaction(unittest.TestCase):
    def test_ai_table_and_context_redacted(self):
        e = {"id": 3, "severity": "HIGH", "tool": "bandit", "rule": "B105",
             "family": "secret", "file": "leak.py", "line": 3,
             "cwe": "", "confidence": "MEDIUM",
             "message": "Possible hardcoded password: 'sup3rs3cretpass'",
             "evidence": 'AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"'}
        md = check_run.build_ai_markdown("x", [e], {"overview": "o",
            "overall_confidence": "low", "online": False, "groups": [
                {"title": "t", "description": "d", "finding_ids": [3],
                 "chunk_ids": [3], "confidence": "low"}]}, "p")
        self.assertNotIn("sup3rs3cretpass", md)
        self.assertNotIn("wJalrXUtnFEMI", md)
        ctx = check_run._entry_line(e)
        self.assertNotIn("wJalrXUtnFEMI", ctx)
