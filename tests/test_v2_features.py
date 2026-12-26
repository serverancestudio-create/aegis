"""Tests for v2 storage features: migrations, policy, accounts, submission,
CVSS, emergency stop, evidence refs, duplicate_of."""
import os
import tempfile
import unittest

os.environ["AEGIS_DATA_DIR"] = tempfile.mkdtemp(prefix="aegis-v2-")
os.environ["AEGIS_CONFIG_DIR"] = tempfile.mkdtemp(prefix="aegis-v2c-")

from security import emergency  # noqa: E402
from storage import repositories as repo  # noqa: E402
from storage.database import connect  # noqa: E402
from storage.migrations import schema_version  # noqa: E402
from validation import cvss  # noqa: E402


class TestMigrationsAndStorage(unittest.TestCase):
    def test_schema_is_v2_with_new_columns(self):
        con = connect(repo.config.db_path())
        try:
            self.assertEqual(schema_version(con), 2)
            cols = {r[1] for r in con.execute("PRAGMA table_info(findings)")}
            for c in ("cvss_vector", "cvss_score", "submitted_at",
                      "responded_at", "bounty_amount", "currency",
                      "time_spent_minutes"):
                self.assertIn(c, cols)
            pcols = {r[1] for r in con.execute("PRAGMA table_info(programs)")}
            for c in ("allowed_tests", "forbidden_tests", "requires_account",
                      "data_restrictions", "disclosure_rules"):
                self.assertIn(c, pcols)
        finally:
            con.close()

    def test_policy_accounts_submission_totals(self):
        pid = repo.add_program("v2prog")
        repo.set_program_policy(pid, checked=True, allowed_tests="idor,xss",
                                forbidden_tests="dos", requires_account=True,
                                data_restrictions="no real user data",
                                disclosure_rules="90 days")
        p = repo.get_program(pid)
        self.assertEqual(p["allowed_tests"], "idor,xss")
        self.assertEqual(p["requires_account"], 1)
        self.assertTrue(p["policy_checked_at"])
        self.assertTrue(repo.add_account(pid, "account A", role="user",
                                         username="t1"))
        self.assertEqual(len(repo.list_accounts(pid)), 1)
        fid = repo.add_finding(pid, title="t", category="sqli")
        repo.set_submission(fid, submitted_at="2026-01-01T00:00:00Z",
                            responded_at="2026-01-05T00:00:00Z",
                            bounty_amount=500, currency="USD",
                            time_spent_minutes=90)
        f = repo.get_finding(fid)
        self.assertEqual(f["bounty_amount"], 500)
        self.assertEqual(f["time_spent_minutes"], 90)
        tot = repo.program_totals(pid)
        self.assertEqual(tot["bounties"].get("USD"), 500)
        self.assertEqual(tot["time_spent_minutes"], 90)


class TestCvss(unittest.TestCase):
    def test_known_scores(self):
        self.assertEqual(cvss.score(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")[1], 9.8)
        self.assertEqual(cvss.score(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")[1], 5.3)
        self.assertEqual(cvss.score(
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H")[1], 7.5)
        ok, sc, _ = cvss.score("AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H")
        self.assertTrue(ok)
        self.assertEqual(sc, 9.9)

    def test_invalid_and_bands(self):
        self.assertFalse(cvss.score("not-a-vector")[0])
        self.assertFalse(cvss.score("CVSS:3.1/AV:N")[0])
        self.assertEqual(cvss.severity_from_score(9.8), "CRITICAL")
        self.assertEqual(cvss.severity_from_score(5.3), "MEDIUM")
        self.assertEqual(cvss.severity_from_score(0.0), "INFO")


class TestEmergencyEvidenceDuplicate(unittest.TestCase):
    def test_emergency_blocks_and_clears(self):
        from recon.http_client import GuardedFetcher
        from scope.destination_guard import DestinationGuard
        from scope.manager import ScopeManager, ScopeRule
        from scope.rate_limiter import RateLimiter
        g = DestinationGuard(
            ScopeManager([ScopeRule(1, "127.0.0.1", "include")]))
        f = GuardedFetcher(g, RateLimiter(1000, 50))
        emergency.trigger("test")
        try:
            r = f.fetch("http://127.0.0.1:1/x", active=True)
            self.assertFalse(r.ok)
            self.assertIn("emergency stop", r.blocked)
        finally:
            emergency.clear("test")
        r2 = f.fetch("http://127.0.0.1:1/x", active=True)
        self.assertNotIn("emergency stop", r2.blocked)

    def test_evidence_refs_are_populated(self):
        import json as _json
        from evidence import manager as ev
        pid = repo.add_program("refs")
        fid = repo.add_finding(pid, title="t", category="config")
        eid = ev.add_note(pid, fid, "note text")
        refs = _json.loads(repo.get_finding(fid)["evidence_refs"])
        self.assertIn(eid, refs)
        eid2 = ev.add_http_exchange(pid, fid, "GET", "https://x/y", 200,
                                    {"Server": "s"}, "ok")
        refs = _json.loads(repo.get_finding(fid)["evidence_refs"])
        self.assertIn(eid2, refs)

    def test_duplicate_of_recorded(self):
        from validation.engine import set_status
        pid = repo.add_program("dup")
        f1 = repo.add_finding(pid, title="a", category="sqli")
        f2 = repo.add_finding(pid, title="b", category="sqli")
        ok, _ = set_status(f2, "DUPLICATE", human=True,
                           extra={"duplicate_of": f1})
        self.assertTrue(ok)
        self.assertEqual(repo.get_finding(f2)["duplicate_of"], f1)


if __name__ == "__main__":
    unittest.main()
