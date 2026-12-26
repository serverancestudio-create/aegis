"""Full-flow integration test: scan -> findings -> hypothesis -> status -> report."""
import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

os.environ["AEGIS_DATA_DIR"] = tempfile.mkdtemp(prefix="aegis-flow-")
os.environ["AEGIS_CONFIG_DIR"] = tempfile.mkdtemp(prefix="aegis-flowc-")

from core.orchestrator import run_source_scan  # noqa: E402
from evidence import manager as ev  # noqa: E402
from hypothesis import engine as hyp  # noqa: E402
from reports.builder import write_report  # noqa: E402
from storage import repositories as repo  # noqa: E402
from validation.engine import set_status  # noqa: E402

FIX = Path(__file__).resolve().parent / "fixtures"


@unittest.skipUnless(shutil.which("semgrep") and shutil.which("bandit"), "external scanners not installed")
class TestFlow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pid = repo.add_program("flowprog", rate_limit_rps=1.0)
        cls.summary = run_source_scan(cls.pid, str(FIX / "vulnerable"))

    def test_scan_found_expected_families(self):
        cats = {f["category"] for f in repo.list_findings(self.pid)}
        for c in ("sqli", "cmdi", "rce", "deserialization", "secret"):
            self.assertIn(c, cats)
        self.assertGreaterEqual(self.summary["findings_added"], 4)

    def test_rescan_deduplicates(self):
        s2 = run_source_scan(self.pid, str(FIX / "vulnerable"))
        self.assertEqual(s2["findings_added"], 0)
        self.assertGreaterEqual(s2["findings_merged"], 1)

    def test_clean_has_no_high(self):
        pid2 = repo.add_program("cleanprog")
        run_source_scan(pid2, str(FIX / "clean"))
        bad = [f for f in repo.list_findings(pid2)
               if f["severity"] in ("HIGH", "CRITICAL")]
        self.assertEqual(bad, [])

    def test_hypothesis_report_cycle(self):
        f = repo.list_findings(self.pid)[0]
        self.assertGreaterEqual(hyp.generate_for_finding(self.pid, f["id"]), 1)
        h = repo.list_hypotheses(self.pid)[-1]
        ok, _ = hyp.decide(h["id"], True, human=False)
        self.assertFalse(ok)
        ok, _ = hyp.decide(h["id"], True, human=True)
        self.assertTrue(ok)
        self.assertEqual(repo.get_hypothesis(h["id"])["status"], "APPROVED")
        self.assertTrue(set_status(f["id"], "NEEDS_REVIEW")[0])
        self.assertFalse(set_status(f["id"], "CONFIRMED", human=False)[0])
        self.assertTrue(set_status(f["id"], "CONFIRMED", human=True)[0])
        self.assertTrue(set_status(f["id"], "REPORT_DRAFTED")[0])
        r = write_report(f["id"], "md")
        self.assertTrue(r["ok"])
        content = Path(r["path"]).read_text("utf-8")
        self.assertIn("## 14. Versions & Tools", content)
        j = write_report(f["id"], "json")
        self.assertTrue(j["ok"])
        json.loads(Path(j["path"]).read_text("utf-8"))

    def test_evidence_note_redacts(self):
        f = repo.list_findings(self.pid)[0]
        ev.add_note(self.pid, f["id"], "Authorization: Bearer tok123456789")
        last = repo.list_evidence(f["id"])[-1]
        self.assertNotIn("tok123456789", last["redacted_text"])
        self.assertIn("[REDACTED]", last["redacted_text"])


if __name__ == "__main__":
    unittest.main()
