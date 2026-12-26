"""Report builder tests: required 14 sections, honesty, escaping."""
import json
import unittest

from reports.builder import (DISCLAIMER, build_html, build_json,
                             build_markdown)

F = {"id": 7, "title": "sqli: py-sqli-string at app.py:18", "category": "sqli",
     "cwe": "CWE-89", "owasp": "A03:2021-Injection",
     "source_tool": "semgrep, bandit", "source_version": "",
     "component": "vulnerable", "location": "app.py:18", "line": 18,
     "severity": "HIGH", "priority": "HIGH", "confidence": "MEDIUM",
     "status": "NEW", "hypothesis_id": None, "reproduction_steps": "",
     "expected_result": "", "observed_result": "cur.execute(x)",
     "impact": "", "remediation": "", "limitations": "static only",
     "not_checked": "cppcheck missing", "reviewed_by_human": 0,
     "created_at": "t", "updated_at": "t"}
P = {"id": 1, "name": "demo", "platform": "h1",
     "policy_url": "https://h1/scope"}
EVID = [{"id": 1, "kind": "note", "sha256": "",
         "redacted_text": "Authorization: [REDACTED]", "created_at": "t"}]


class TestReports(unittest.TestCase):
    def test_markdown_has_all_14_sections(self):
        md = build_markdown(F, P, EVID)
        for i in range(1, 15):
            self.assertIn(f"## {i}.", md, f"missing section {i}")
        self.assertIn(DISCLAIMER, md)
        self.assertIn("not yet reviewed by a human", md)

    def test_missing_fields_are_admitted_not_invented(self):
        md = build_markdown(F, P, EVID)
        self.assertIn("(not recorded", md)
        self.assertNotIn("100%", md)
        self.assertNotIn("بدون آسیب", md)

    def test_html_is_escaped(self):
        evil = dict(F, title="<script>alert(1)</script>")
        h = build_html(evil, P, EVID)
        self.assertNotIn("<script>alert(1)</script>", h)
        self.assertIn("&lt;script&gt;", h)
        self.assertIn("<h1>", h)

    def test_json_is_valid_and_redacted(self):
        j = json.loads(build_json(F, P, EVID))
        self.assertEqual(j["finding"]["id"], 7)
        self.assertEqual(j["generator"].startswith("AEGIS v"), True)
        self.assertIn("[REDACTED]", j["evidence"][0]["redacted_text"])


if __name__ == "__main__":
    unittest.main()
