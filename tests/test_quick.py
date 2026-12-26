"""Tests for the one-page quick flow: single-file scan, AI summary
validator, quick report exporter."""
import os
import shutil
import tempfile
import unittest
from pathlib import Path

os.environ["AEGIS_DATA_DIR"] = tempfile.mkdtemp(prefix="aegis-quick-")
os.environ["AEGIS_CONFIG_DIR"] = tempfile.mkdtemp(prefix="aegis-quickc-")

from ai import output_validator as V  # noqa: E402
from core.orchestrator import run_quick_scan  # noqa: E402
from reports.quick import (build_quick_html, build_quick_markdown,  # noqa: E402
                           write_quick_report)

FIX = Path(__file__).resolve().parent / "fixtures"


@unittest.skipUnless(shutil.which("semgrep") and shutil.which("bandit"), "external scanners not installed")
class TestQuickScanSingleFile(unittest.TestCase):
    def test_single_file_target_works(self):
        from storage import repositories as repo
        pid, summary, findings = run_quick_scan(
            str(FIX / "vulnerable" / "app.py"))
        self.assertEqual(summary["component"], "app.py")
        self.assertEqual(summary["files"], 1)
        # order-independent: use all findings of the Quick Checks program
        cats = {f["category"] for f in repo.list_findings(pid)}
        for c in ("sqli", "cmdi", "secret"):
            self.assertIn(c, cats)
        # tool states are explicit for every scanner
        states = {t["tool"]: t["state"] for t in summary["tools"]}
        self.assertEqual(len(states), 9)
        for st in states.values():
            self.assertIn(st, ("CHECKED", "NOT_CHECKED", "FAILED",
                               "CANCELLED"))

    def test_second_run_dedupes(self):
        run_quick_scan(str(FIX / "vulnerable" / "app.py"))
        pid, summary, findings = run_quick_scan(
            str(FIX / "vulnerable" / "app.py"))
        self.assertEqual(len(findings), 0)
        self.assertGreaterEqual(summary["findings_merged"], 1)


class TestSummaryValidator(unittest.TestCase):
    def test_valid_summary_labeled(self):
        ok, err, c = V.validate_summary({
            "summary": "Tools found SQLi and shell usage.",
            "overall_confidence": "medium",
            "findings": [{"id": 3, "note": "f-string SQL", "confidence": "high"}]})
        self.assertTrue(ok, err)
        self.assertEqual(c["label"], V.AI_LABEL)
        self.assertEqual(c["findings"][0]["id"], 3)
        self.assertEqual(c["overall_confidence"], "medium")

    def test_state_fields_stripped(self):
        ok, _, c = V.validate_summary({
            "summary": "x", "overall_confidence": "low",
            "status": "CONFIRMED", "confirmed": True})
        self.assertTrue(ok)
        self.assertNotIn("status", c)
        self.assertNotIn("confirmed", c)

    def test_missing_summary_rejected(self):
        self.assertFalse(V.validate_summary({"overall_confidence": "low"})[0])
        self.assertFalse(V.validate_summary(None)[0])

    def test_bad_confidence_normalized(self):
        ok, _, c = V.validate_summary({"summary": "x",
                                       "overall_confidence": "ABSOLUTE"})
        self.assertEqual(c["overall_confidence"], "low")

    def test_invalid_findings_entries_skipped(self):
        ok, _, c = V.validate_summary({
            "summary": "x",
            "findings": [{"id": "abc", "note": "n"}, {"id": 4}, "junk"]})
        self.assertTrue(ok)
        self.assertEqual(c["findings"], [])


class TestQuickReport(unittest.TestCase):
    SUMMARY = {"component": "demo", "files": 1, "languages": ["python"],
               "tools": [{"tool": "bandit", "state": "CHECKED", "count": 2,
                          "reason": ""},
                         {"tool": "flawfinder", "state": "NOT_CHECKED",
                          "count": 0, "reason": "not installed"}],
               "findings_added": 2, "findings_merged": 0}
    FINDINGS = [{"id": 1, "severity": "HIGH", "category": "sqli",
                 "location": "app.py:14", "source_tool": "bandit, semgrep",
                 "cwe": "CWE-89", "confidence": "MEDIUM",
                 "title": "sqli: B608 at app.py:14",
                 "observed_result": "cur.execute(f'...')"}]
    AI = {"summary": "One SQL injection found.", "overall_confidence": "medium",
          "findings": [{"id": 1, "note": "f-string SQL", "confidence": "high"}],
          "label": V.AI_LABEL}

    def test_markdown_contains_everything(self):
        md = build_quick_markdown("demo", self.SUMMARY, self.FINDINGS, self.AI)
        self.assertIn("# AEGIS Quick Scan — demo", md)
        self.assertIn("| bandit | CHECKED | 2 |", md)
        self.assertIn("flawfinder | NOT_CHECKED", md)
        self.assertIn("AI suggestion (not verified)", md)
        self.assertIn("One SQL injection found.", md)
        self.assertIn("does not prove the code is secure", md)

    def test_no_ai_case_is_honest(self):
        md = build_quick_markdown("demo", self.SUMMARY, self.FINDINGS, None)
        self.assertIn("AI summary was not requested", md)

    def test_html_and_write(self):
        h = build_quick_html("demo", self.SUMMARY, self.FINDINGS, self.AI)
        self.assertIn("<!DOCTYPE html>", h)
        p = write_quick_report("demo", self.SUMMARY, self.FINDINGS,
                               self.AI, "md")
        self.assertTrue(os.path.isfile(p))


if __name__ == "__main__":
    unittest.main()
