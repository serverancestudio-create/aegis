"""Storage roundtrip tests (isolated temp data dir)."""
import os
import tempfile
import unittest

os.environ["AEGIS_DATA_DIR"] = tempfile.mkdtemp(prefix="aegis-db-")
os.environ["AEGIS_CONFIG_DIR"] = tempfile.mkdtemp(prefix="aegis-cfg-")

from storage import repositories as repo  # noqa: E402


class TestStorage(unittest.TestCase):
    def test_program_scope_assets(self):
        pid = repo.add_program("demo", platform="hackerone", rate_limit_rps=0.5)
        p = repo.get_program(pid)
        self.assertEqual(p["name"], "demo")
        self.assertEqual(p["rate_limit_rps"], 0.5)
        repo.add_scope_rule(pid, "example.com", "include")
        repo.add_scope_rule(pid, "admin.example.com", "exclude")
        rules = repo.list_scope_rules(pid)
        self.assertEqual({r["kind"] for r in rules}, {"include", "exclude"})
        a1 = repo.add_asset(pid, "host", "example.com", source="manual")
        a2 = repo.add_asset(pid, "host", "example.com", source="manual")
        self.assertEqual(a1, a2)  # unique per (program,kind,value)
        e1 = repo.add_endpoint(pid, "GET", "/login", params=["user", "pass"])
        self.assertTrue(e1)

    def test_finding_lifecycle_fields(self):
        pid = repo.add_program("demo2")
        fid = repo.add_finding(pid, title="t", category="sqli",
                               location="app.py:18", severity="HIGH")
        f = repo.get_finding(fid)
        self.assertEqual(f["status"], "NEW")
        self.assertEqual(f["reviewed_by_human"], 0)
        repo.update_finding(fid, status="NEEDS_REVIEW")
        self.assertEqual(repo.get_finding(fid)["status"], "NEEDS_REVIEW")
        dup = repo.find_duplicate(pid, "app.py:18", "sqli")
        self.assertEqual(dup["id"], fid)

    def test_hypothesis_evidence_knowledge_audit(self):
        pid = repo.add_program("demo3")
        hid = repo.add_hypothesis(pid, title="h", proposed_test="benign probe",
                                  expected_result="x", refuting_result="y")
        self.assertEqual(repo.get_hypothesis(hid)["status"], "DRAFT")
        eid = repo.add_evidence(pid, None, "note", redacted_text="safe text")
        self.assertTrue(eid)
        kid = repo.add_knowledge("IDOR checklist", "test with own accounts",
                                 tags="idor,bac", cwe="CWE-639")
        found = repo.search_knowledge("idor")
        self.assertTrue(any(k["id"] == kid for k in found))
        repo.audit("test", "hello", actor="unit")
        self.assertTrue(any("hello" in a["message"] for a in repo.audit_tail(10)))
        st = repo.stats(pid)
        self.assertGreaterEqual(st["findings"], 0)


if __name__ == "__main__":
    unittest.main()
