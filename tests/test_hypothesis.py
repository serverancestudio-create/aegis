"""Hypothesis engine tests: every category yields a complete hypothesis."""
import unittest

from hypothesis import engine

REQUIRED = ("title", "category", "logic", "preconditions", "proposed_test",
            "risk", "authorization_needed", "expected_result",
            "refuting_result", "confidence")

CATS = ["sqli", "cmdi", "rce", "deserialization", "secret", "xss",
        "traversal", "crypto", "config", "dependency", "other"]


class TestHypotheses(unittest.TestCase):
    def test_all_categories_complete(self):
        for cat in CATS:
            f = {"location": "app.py:10", "source_tool": "bandit",
                 "title": f"{cat} finding", "category": cat}
            ts = engine.templates_for(f)
            self.assertEqual(len(ts), 1, cat)
            for key in REQUIRED:
                self.assertTrue(str(ts[0].get(key, "")).strip(),
                                f"{cat} missing {key}")

    def test_secret_template_forbids_testing_credential(self):
        f = {"location": "app.py:12", "source_tool": "gitleaks",
             "title": "secret", "category": "secret"}
        t = engine.templates_for(f)[0]
        self.assertIn("Do NOT test the credential", t["logic"])

    def test_decide_requires_human(self):
        ok, why = engine.decide(1, approve=True, human=False)
        self.assertFalse(ok)
        self.assertIn("human", why)


if __name__ == "__main__":
    unittest.main()
