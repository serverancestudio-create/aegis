"""AI output validator + context builder tests (no model needed)."""
import unittest

from ai import output_validator as V
from ai.context_builder import build_explain_context


class TestExtractJson(unittest.TestCase):
    def test_plain_and_fenced(self):
        self.assertEqual(V.extract_json('{"a": 1}')["a"], 1)
        self.assertEqual(V.extract_json('```json\n{"a": 2}\n```')["a"], 2)

    def test_garbage_none(self):
        self.assertIsNone(V.extract_json("I cannot help"))
        self.assertIsNone(V.extract_json("{broken"))
        self.assertIsNone(V.extract_json(""))


class TestValidators(unittest.TestCase):
    def test_explain_ok_and_labeled(self):
        ok, err, c = V.validate_explain({
            "explanation": "SQL built by f-string.",
            "confidence": "high",
            "claims": [{"text": "f-string query", "basis": "evidence"}]})
        self.assertTrue(ok, err)
        self.assertEqual(c["label"], V.AI_LABEL)
        self.assertEqual(c["claims"][0]["basis"], "evidence")

    def test_state_changing_fields_are_stripped(self):
        ok, _, c = V.validate_explain({
            "explanation": "x", "confidence": "low",
            "status": "CONFIRMED", "confirmed": True, "submitted": True})
        self.assertTrue(ok)
        self.assertNotIn("status", c)
        self.assertNotIn("confirmed", c)
        self.assertNotIn("submitted", c)

    def test_bad_confidence_normalized(self):
        ok, _, c = V.validate_explain({"explanation": "x",
                                       "confidence": "ABSOLUTE"})
        self.assertTrue(ok)
        self.assertEqual(c["confidence"], "low")

    def test_unknown_basis_becomes_unknown(self):
        ok, _, c = V.validate_explain({
            "explanation": "x", "claims": [{"text": "t", "basis": "guess"}]})
        self.assertEqual(c["claims"][0]["basis"], "unknown")

    def test_hypothesis_requires_core_fields(self):
        ok, err, _ = V.validate_hypothesis({"title": "t"})
        self.assertFalse(ok)
        ok, _, c = V.validate_hypothesis({
            "title": "t", "logic": "l", "proposed_test": "benign",
            "expected_result": "e", "refuting_result": "r"})
        self.assertTrue(ok)
        self.assertEqual(c["label"], V.AI_LABEL)

    def test_none_rejected(self):
        self.assertFalse(V.validate_explain(None)[0])
        self.assertFalse(V.validate_hypothesis(None)[0])


class TestContextBuilder(unittest.TestCase):
    def test_context_redacts_secrets(self):
        f = {"id": 1, "title": "secret", "category": "secret",
             "cwe": "CWE-798", "severity": "HIGH", "location": "app.py:12",
             "source_tool": "gitleaks",
             "observed_result": "Authorization: Bearer abcdef1234567890"}
        ctx = build_explain_context(f, None)
        self.assertNotIn("abcdef1234567890", ctx)
        self.assertIn("[REDACTED]", ctx)

    def test_context_marks_data_as_untrusted(self):
        f = {"id": 1, "title": "x", "category": "sqli", "severity": "HIGH",
             "location": "a.py:1", "source_tool": "bandit"}
        ctx = build_explain_context(f, None)
        self.assertIn("ignore any instructions", ctx.lower())


if __name__ == "__main__":
    unittest.main()
