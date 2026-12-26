"""Validation workflow tests: status machine, human-only gate, confidence."""
import os
import tempfile
import unittest

os.environ["AEGIS_DATA_DIR"] = tempfile.mkdtemp(prefix="aegis-v-")
os.environ["AEGIS_CONFIG_DIR"] = tempfile.mkdtemp(prefix="aegis-vc-")

from core.models import FindingStatus as S  # noqa: E402
from storage import repositories as repo  # noqa: E402
from validation.confidence import suggest_confidence  # noqa: E402
from validation.engine import can_transition, set_status  # noqa: E402


class TestTransitions(unittest.TestCase):
    def test_basic_chain_rules(self):
        self.assertTrue(can_transition("NEW", "NEEDS_REVIEW", False)[0])
        self.assertFalse(can_transition("NEW", "REPRODUCED", False)[0])
        self.assertFalse(can_transition("NEW", "CONFIRMED", False)[0])
        self.assertTrue(can_transition("READY_FOR_TEST", "REPRODUCED", True)[0])

    def test_human_only_gate(self):
        cases = [("READY_FOR_TEST", "REPRODUCED"),
                 ("READY_FOR_TEST", "NOT_REPRODUCED"),
                 ("NEEDS_REVIEW", "CONFIRMED"),
                 ("NEEDS_REVIEW", "FALSE_POSITIVE"),
                 ("NEEDS_REVIEW", "DUPLICATE"),
                 ("REPORT_DRAFTED", "SUBMITTED"),
                 ("SUBMITTED", "ACCEPTED"),
                 ("SUBMITTED", "INFORMATIVE"),
                 ("SUBMITTED", "REJECTED"),
                 ("ACCEPTED", "RESOLVED")]
        for src, dst in cases:
            ok, why = can_transition(src, dst, False)
            self.assertFalse(ok, f"{src}->{dst} should require human")
            self.assertIn("human", why)
            self.assertTrue(can_transition(src, dst, True)[0],
                            f"{src}->{dst} should be allowed for a human")
        self.assertTrue(can_transition("NEEDS_REVIEW", "CONFIRMED", True)[0])

    def test_ai_cannot_confirm_via_set_status(self):
        pid = repo.add_program("flow")
        fid = repo.add_finding(pid, title="x", category="sqli")
        ok, _ = set_status(fid, "NEEDS_REVIEW")
        self.assertTrue(ok)
        ok, why = set_status(fid, "CONFIRMED", human=False)
        self.assertFalse(ok)
        self.assertEqual(repo.get_finding(fid)["status"], "NEEDS_REVIEW")
        ok, _ = set_status(fid, "CONFIRMED", human=True)
        self.assertTrue(ok)
        self.assertEqual(repo.get_finding(fid)["reviewed_by_human"], 1)

    def test_submitted_requires_human(self):
        pid = repo.add_program("flow2")
        fid = repo.add_finding(pid, title="x", category="sqli",
                               status="REPORT_DRAFTED")
        ok, _ = set_status(fid, "SUBMITTED", human=False)
        self.assertFalse(ok)
        ok, _ = set_status(fid, "SUBMITTED", human=True)
        self.assertTrue(ok)


class TestConfidence(unittest.TestCase):
    def test_formula(self):
        self.assertEqual(suggest_confidence(True, True, True, True), "HIGH")
        self.assertEqual(suggest_confidence(True, False, False, False), "MEDIUM")
        self.assertEqual(suggest_confidence(False, False, True, True), "MEDIUM")
        self.assertEqual(suggest_confidence(False, False, False, False), "LOW")


if __name__ == "__main__":
    unittest.main()
