"""Final-phase tests: finding model, validation, risk, correlations, reports."""
import csv
import json
import os
import shutil
import tempfile
import unittest

os.environ.setdefault("AEGIS_DATA_DIR", tempfile.mkdtemp(prefix="aegis-fin-"))
os.environ.setdefault("AEGIS_CONFIG_DIR", tempfile.mkdtemp(prefix="aegis-finc-"))

from core import finding_model as FM  # noqa: E402
from core import report_engine as RE  # noqa: E402
from core import router, toolchain  # noqa: E402


def E(**kw):
    base = {"id": 1, "tool": "semgrep", "rule": "r1", "family": "other",
            "severity": "HIGH", "file": "a.py", "line": 1, "cwe": "",
            "confidence": "MEDIUM", "message": "msg", "evidence": ""}
    base.update(kw)
    return base


class TestModelNormalization(unittest.TestCase):
    def test_fields_uid_cve_redaction(self):
        e = E(tool="osv-scanner", rule="CVE-2021-23337", family="dependency",
              message="lodash vuln", evidence="key AKIAZ7XQ4WJ2MNPQ3RTA leaked",
              severity="high", confidence="high")
        fs = FM.normalize([e], "proj.zip", "code", "2026-01-01T00:00:00Z")
        f = fs[0]
        for k in ("id", "uid", "tool", "rule", "title", "description",
                  "severity", "confidence", "category", "cwe", "cve",
                  "file", "line", "column", "target", "evidence",
                  "remediation", "verification", "first_detected",
                  "dup_group", "dup_group_size", "dup_tools", "risk"):
            self.assertIn(k, f)
        self.assertEqual(f["severity"], "HIGH")
        self.assertEqual(f["cve"], "CVE-2021-23337")
        self.assertEqual(f["uid"], FM._uid("osv-scanner", "CVE-2021-23337", "a.py", 1, ""))
        self.assertNotIn("AKIAZ7XQ4WJ2MNPQ3RTA", f["evidence"])
        self.assertIn("REDACTED", f["evidence"])
        self.assertEqual(f["remediation"], "")

    def test_invalid_severity_normalized(self):
        fs = FM.normalize([E(severity="weird")], "s", "code", "t")
        self.assertEqual(fs[0]["severity"], "INFO")

    def test_duplicate_group_same_line_two_tools(self):
        es = [E(id=1, tool="bandit", rule="B506", family="deserialization", line=8),
              E(id=2, tool="semgrep", rule="py-deser-yaml-unsafe", family="deserialization", line=8)]
        fs = FM.normalize(es, "s", "code", "t")
        n = FM.assign_dup_groups(fs)
        self.assertEqual(n, 1)
        self.assertEqual(fs[0]["dup_group"], fs[1]["dup_group"])
        self.assertEqual(fs[0]["dup_group_size"], 2)
        self.assertEqual(sorted(fs[0]["dup_tools"]), ["bandit", "semgrep"])

    def test_no_duplicates_diff_family(self):
        es = [E(id=1, family="sqli", line=5), E(id=2, family="cmdi", line=5)]
        fs = FM.normalize(es, "s", "code", "t")
        FM.assign_dup_groups(fs)
        self.assertIsNone(fs[0]["dup_group"])


class TestValidationAndRisk(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="aegis-src-")
        with open(os.path.join(self.root, "app.py"), "w") as fh:
            fh.write("import yaml\n\ndef load(t):\n    return yaml.load(t)\n")

    def test_confirmed_when_source_matches(self):
        fs = FM.normalize([E(family="deserialization", file="app.py", line=4)],
                          "s", "code", "t")
        FM.validate(fs, root=self.root, mode="code")
        self.assertEqual(fs[0]["verification"]["status"], "confirmed")

    def test_false_positive_when_signature_absent(self):
        fs = FM.normalize([E(family="deserialization", file="app.py", line=1)],
                          "s", "code", "t")
        FM.validate(fs, root=self.root, mode="code")
        self.assertEqual(fs[0]["verification"]["status"], "false_positive")

    def test_duplicate_two_tools_strongly_supported(self):
        es = [E(id=1, tool="a", family="other", file="x.bin", line=2),
              E(id=2, tool="b", family="other", file="x.bin", line=2)]
        fs = FM.normalize(es, "s", "code", "t")
        FM.assign_dup_groups(fs)
        FM.validate(fs, root=self.root, mode="code")
        self.assertEqual(fs[0]["verification"]["status"], "strongly_supported")

    def test_potential_and_unverified(self):
        es = [E(id=1, family="other", evidence="snippet"),
              E(id=2, family="other", evidence="")]
        fs = FM.normalize(es, "s", "code", "t")
        FM.validate(fs, root=self.root, mode="code")
        self.assertEqual(fs[0]["verification"]["status"], "potential")
        self.assertEqual(fs[1]["verification"]["status"], "unverified")

    def test_dependency_cve_strongly_supported(self):
        fs = FM.normalize([E(family="dependency", rule="CVE-2020-1234",
                             tool="osv-scanner")], "s", "code", "t")
        FM.validate(fs, root=self.root, mode="code")
        self.assertEqual(fs[0]["verification"]["status"], "strongly_supported")

    def test_web_validation(self):
        es = [E(id=1, tool="aegis-webcheck", family="config", line=0,
                file="https://x/", severity="MEDIUM",
                description="missing header"),
              E(id=2, tool="httpx", family="fingerprint", line=0,
                file="https://x/", severity="INFO", evidence="t")]
        fs = FM.normalize(es, "https://x/", "web", "t")
        FM.validate(fs, root=None, mode="web")
        self.assertEqual(fs[0]["verification"]["status"], "confirmed")
        self.assertEqual(fs[1]["verification"]["status"], "potential")

    def test_risk_formula(self):
        fs = FM.normalize([E(severity="CRITICAL", confidence="HIGH",
                             family="deserialization", file="app.py", line=4)],
                          "s", "code", "t")
        FM.validate(fs, root=self.root, mode="code")
        FM.score_risk(fs, mode="code")
        r = fs[0]["risk"]
        self.assertEqual(r["severity_weight"], 10.0)
        self.assertEqual(r["validation_multiplier"], 1.0)
        self.assertEqual(r["score"], 10.0)
        self.assertIn("formula", r)
        # medium potential: 4 * 0.85 * 0.65 = 2.21
        fs2 = FM.normalize([E(severity="MEDIUM", confidence="MEDIUM",
                              family="other", evidence="e")], "s", "code", "t")
        FM.validate(fs2, root=None, mode="code")
        FM.score_risk(fs2, mode="code")
        self.assertEqual(fs2[0]["risk"]["score"], 2.21)

    def test_correlations(self):
        es = [E(id=1, family="secret", file="a.py", line=1, tool="gitleaks"),
              E(id=2, family="sqli", file="a.py", line=9, tool="bandit"),
              E(id=3, family="dependency", rule="CVE-2020-9999",
                tool="osv-scanner", file="req.txt")]
        fs = FM.normalize(es, "s", "code", "t")
        FM.assign_dup_groups(fs)
        FM.validate(fs, root=None, mode="code")
        corr = FM.correlate(fs)
        rules = {c["rule"] for c in corr}
        self.assertIn("multi-weakness-file", rules)
        self.assertIn("secrets-and-vulnerable-deps", rules)
        self.assertTrue(all(c["finding_ids"] for c in corr))

    def test_build_model_stats(self):
        es = [E(id=1), E(id=2, severity="LOW", family="other", line=50)]
        per_tool = [{"tool": "t", "state": "CHECKED", "reason": "",
                     "version": "1", "findings": []}]
        m = FM.build_model(es, per_tool, "s", "code", root=self.root)
        self.assertEqual(m["stats"]["total"], 2)
        self.assertEqual(m["stats"]["by_severity"]["LOW"], 1)
        self.assertEqual(m["meta"]["schema"], "aegis.finding.model/1.7")


class TestReportEngine(unittest.TestCase):
    def _model(self):
        es = [E(id=1, severity="HIGH", confidence="HIGH", family="sqli",
                rule="py-sqli-string", message="sql inj", file="app.py",
                line=10, evidence="cur.execute(q)"),
              E(id=2, severity="LOW", tool="ruff", rule="RUF100",
                family="code-quality", file="app.py", line=2,
                confidence="MEDIUM")]
        per_tool = [
            {"tool": "bandit", "state": "CHECKED", "reason": "",
             "version": "1.9", "findings": []},
            {"tool": "codeql", "state": "NOT_CHECKED",
             "reason": "needs --online", "version": "", "findings": []}]
        root = tempfile.mkdtemp(prefix="aegis-rep-")
        with open(os.path.join(root, "app.py"), "w") as fh:
            fh.write("x = 1\n\n\n\n\n\n\n\n\ncur.execute(q)\n")
        return FM.build_model(es, per_tool, "proj.zip", "code", root=root)

    def test_all_formats_written_and_valid(self):
        model = self._model()
        out = tempfile.mkdtemp(prefix="rep-")
        paths = RE.write_reports(
            out, model, source="proj.zip", mode="code", started="t0",
            finished="t1",
            plan=[{"tool": "codeql", "run": False, "reason": "needs --online"}],
            formats=["json", "md", "html", "csv", "sarif"])
        self.assertEqual(set(paths), {"json", "report", "md", "html", "csv", "sarif"})
        for p in paths.values():
            self.assertTrue(os.path.isfile(p))
        j = json.load(open(paths["json"]))
        self.assertEqual(j["schema"], "aegis.finding.model/1.7")
        self.assertEqual(len(j["findings"]), 2)
        md = open(paths["md"]).read()
        for h in ("## 1. Executive Summary", "## 3. Tools Executed",
                  "## 4. Tools Not Executed or Incomplete", "## 5. Coverage",
                  "## 6. Findings by Severity", "## 7. Validation Summary",
                  "## 8. Duplicate Groups", "## 9. Correlations",
                  "## 10. Findings Detail", "## 11. Limitations",
                  "## 12. Final Assessment"):
            self.assertIn(h, md)
        self.assertIn("NOT_CHECKED", md)
        self.assertIn("needs --online", md)
        self.assertIn("Final Assessment", open(paths["html"]).read())
        rows = list(csv.reader(open(paths["csv"])))
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0][0], "id")
        s = json.load(open(paths["sarif"]))
        self.assertEqual(s["version"], "2.1.0")
        run = s["runs"][0]
        self.assertEqual(len(run["results"]), 2)
        levels = [r["level"] for r in run["results"]]
        self.assertIn("error", levels)
        self.assertIn("note", levels)
        self.assertTrue(all("partialFingerprints" in r for r in run["results"]))
        self.assertTrue(run["tool"]["driver"]["rules"])

    def test_sarif_parser(self):
        sarif = {"runs": [{"tool": {"driver": {"rules": [{
            "id": "py/sql-injection",
            "properties": {"tags": ["security", "external/cwe/cwe-089"]}}]}},
            "results": [{"ruleId": "py/sql-injection", "level": "error",
                        "message": {"text": "SQL inj"},
                        "locations": [{"physicalLocation": {
                            "artifactLocation": {"uri": "app.py"},
                            "region": {"startLine": 12}}}]}]}]}
        fs = toolchain.parse_sarif(json.dumps(sarif), "/r")
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].tool, "codeql")
        self.assertEqual(fs[0].severity.value, "HIGH")
        self.assertEqual(fs[0].cwe, "CWE-89")
        self.assertEqual(fs[0].line, 12)


class TestModesAndCodeql(unittest.TestCase):
    def test_light_plan_skips_slow_tools(self):
        D, run = router.plan_code({"languages": {"Python": 2}, "manifests": []},
                                  [], deep=False)
        self.assertNotIn("trufflehog", run)
        self.assertNotIn("bearer", run)
        self.assertNotIn("syft", run)
        self.assertIn("ruff", run)
        self.assertIn("detect-secrets", run)
        self.assertIn("codeql", [d["tool"] for d in D])

    @unittest.skipUnless(shutil.which("codeql"), "codeql is not installed")
    def test_codeql_requires_online(self):
        r = toolchain.run_external("codeql", tempfile.mkdtemp(), online=False,
                                   langs=["Python"])
        self.assertEqual(r["state"], "NOT_CHECKED")
        self.assertIn("online", (r["reason"] or "").lower())


class TestEndToEndFormats(unittest.TestCase):
    def test_run_check_writes_format_pack_and_clean_project(self):
        from pathlib import Path
        from core import check_run
        fix = Path(__file__).resolve().parent / "fixtures" / "fixable"
        out = Path(tempfile.mkdtemp(prefix="fin-e2e-")) / "out"
        res = check_run.run_check(str(fix), str(out), use_ai=False,
                                  formats=["json", "md", "csv", "sarif"])
        self.assertEqual(res["mode"], "code")
        names = sorted(p.name for p in out.iterdir())
        for n in ("raw-tools-report.md", "findings.json", "report.json",
                  "report.md", "findings.csv", "report.sarif"):
            self.assertIn(n, names)
        self.assertIn("by_validation", res["stats"])
        sarif = json.load(open(out / "report.sarif"))
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertGreaterEqual(sarif["runs"][0]["results"].__len__(), 1)
        # clean project must not receive fabricated findings
        clean = Path(tempfile.mkdtemp(prefix="cleanproj-"))
        (clean / "main.py").write_text("def add(a, b):\n    return a + b\n")
        out2 = Path(tempfile.mkdtemp(prefix="fin-clean-"))
        res2 = check_run.run_check(str(clean), str(out2), use_ai=False,
                                   formats=["md"])
        self.assertEqual(res2["stats"]["total"], 0)
        md = (out2 / "report.md").read_text()
        self.assertIn("No findings were produced", md)

    def test_default_run_keeps_two_report_contract(self):
        from pathlib import Path
        from core import check_run
        clean = Path(tempfile.mkdtemp(prefix="cleanproj2-"))
        (clean / "main.py").write_text("x = 1\n")
        out = Path(tempfile.mkdtemp(prefix="fin-default-"))
        res = check_run.run_check(str(clean), str(out), use_ai=False)
        self.assertEqual(res["report_files"], {})
        self.assertEqual([p.name for p in out.iterdir()],
                         ["raw-tools-report.md"])


if __name__ == "__main__":
    unittest.main()
