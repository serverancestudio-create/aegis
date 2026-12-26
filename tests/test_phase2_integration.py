"""Phase-2 integration tests: router decisions, parsers, full-coverage AI report."""
import json
import os
import tempfile
import unittest
import zipfile

os.environ.setdefault("AEGIS_DATA_DIR", tempfile.mkdtemp(prefix="aegis-p2-"))
os.environ.setdefault("AEGIS_CONFIG_DIR", tempfile.mkdtemp(prefix="aegis-p2c-"))

from core import check_run, router, toolchain  # noqa: E402
from core import web_runner  # noqa: E402


class TestRouter(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(router.classify_source("https://example.com/x")["mode"], "web")
        self.assertEqual(router.classify_source("http://a.b/")["mode"], "web")
        tmp = tempfile.mkdtemp()
        self.assertEqual(router.classify_source(tmp)["mode"], "code")
        f = os.path.join(tmp, "a.py")
        open(f, "w").write("x = 1\n")
        self.assertEqual(router.classify_source(f)["kind"], "file")
        z = os.path.join(tmp, "p.zip")
        zipfile.ZipFile(z, "w").close()
        self.assertEqual(router.classify_source(z)["kind"], "zip")
        with self.assertRaises(ValueError):
            router.classify_source("/no/such/path-xyz")

    def test_plan_python(self):
        D, run = router.plan_code({"languages": {"Python": 3}, "manifests": []}, [])
        dm = {d["tool"]: d for d in D}
        self.assertTrue(dm["bandit"]["run"])
        self.assertTrue(dm["aegis-taint"]["run"])
        self.assertTrue(dm["ruff"]["run"])
        self.assertTrue(dm["detect-secrets"]["run"])
        self.assertFalse(dm["gosec"]["run"])
        self.assertFalse(dm["brakeman"]["run"])
        self.assertFalse(dm["checkov"]["run"])
        self.assertFalse(dm["osv-scanner"]["run"])
        self.assertIn("ruff", run)
        self.assertNotIn("gosec", run)

    def test_plan_go_ruby_iac_manifest(self):
        D, _ = router.plan_code({"languages": {"Go": 2},
                                 "manifests": ["go.mod"]}, [])
        dm = {d["tool"]: d for d in D}
        self.assertTrue(dm["gosec"]["run"])
        self.assertTrue(dm["syft"]["run"])
        self.assertTrue(dm["osv-scanner"]["run"])
        Dr = {d["tool"]: d for d in router.plan_code(
            {"languages": {"Ruby": 2}, "manifests": ["Gemfile"]}, [])[0]}
        self.assertTrue(Dr["brakeman"]["run"])
        Di = {d["tool"]: d for d in router.plan_code(
            {"languages": {}, "manifests": []}, ["/x/Dockerfile"])[0]}
        self.assertTrue(Di["checkov"]["run"])
        self.assertTrue(Di["kics"]["run"])
        self.assertFalse(Di["codeql"]["run"])

    def test_detect_iac(self):
        tmp = tempfile.mkdtemp()
        open(os.path.join(tmp, "Dockerfile"), "w").write("FROM scratch\n")
        open(os.path.join(tmp, "k8s.yaml"), "w").write(
            "apiVersion: v1\nkind: Pod\n")
        open(os.path.join(tmp, "main.tf"), "w").write('resource "x" "y" {}\n')
        self.assertGreaterEqual(len(router.detect_iac(tmp)), 3)

    def test_web_plan_light_deep(self):
        D = {d["tool"]: d for d in web_runner.plan_web(
            "https://example.com", deep=False)}
        self.assertTrue(D["aegis-webcheck"]["run"])
        self.assertTrue(D["httpx"]["run"])
        self.assertFalse(D["nuclei"]["run"])
        self.assertFalse(D["subfinder"]["run"])
        D2 = {d["tool"]: d for d in web_runner.plan_web(
            "https://example.com", deep=True)}
        self.assertTrue(D2["nuclei"]["run"])
        self.assertTrue(D2["katana"]["run"])
        self.assertTrue(D2["subfinder"]["run"])
        self.assertTrue(D2["dnsx"]["run"])
        self.assertFalse(D2["naabu"]["run"])

    def test_web_requires_authorization_and_scope(self):
        with self.assertRaises(ValueError):
            web_runner.run_web_plan("https://example.com", authorized=False)
        with self.assertRaises(ValueError):
            web_runner.run_web_plan("https://evil.example.net/x",
                                    authorized=True, scopes=["example.com"])


class TestParserSamples(unittest.TestCase):
    def test_gosec(self):
        txt = json.dumps({"Issues": [{"severity": "HIGH", "confidence": "HIGH",
                                      "rule_id": "G401", "details": "x",
                                      "file": "/r/a.go", "line": 9,
                                      "code": "md5.New()",
                                      "cwe": {"id": "328"}}]})
        fs = toolchain.parse_gosec(txt, "/r")
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].rule, "G401")
        self.assertTrue(fs[0].cwe.startswith("CWE-328"))

    def test_detect_secrets(self):
        txt = json.dumps({"results": {"/r/conf.py": [
            {"type": "Secret Keyword", "line_number": 4,
             "hashed_secret": "aa"}]}})
        self.assertEqual(len(toolchain.parse_detect_secrets(txt, "/r")), 1)

    def test_trufflehog_redacts_raw(self):
        line = json.dumps({"DetectorName": "AWS",
                           "Raw": "AKIAZ7XQ4WJ2MNPQ3RTA",
                           "SourceMetadata": {"Data": {"Filesystem": {
                               "file": "/r/a.py", "line": 3}}}})
        fs = toolchain.parse_trufflehog(line, "/r")
        self.assertEqual(len(fs), 1)
        self.assertNotIn("AKIAZ7XQ4WJ2MNPQ3RTA", fs[0].evidence)

    def test_osv_checkov_kics_ruff_bearer(self):
        osv = json.dumps({"results": [{"source": {"path": "req.txt"},
                                       "packages": [{"package": {
                                           "name": "x", "version": "1.0",
                                           "ecosystem": "PyPI"},
                                           "vulnerabilities": [{
                                               "id": "OSV-1", "summary": "s",
                                               "aliases": ["CVE-1"]}]}]}]})
        self.assertEqual(len(toolchain.parse_osv(osv, "/r")), 1)
        cv = json.dumps({"results": {"failed_checks": [{
            "check_id": "CKV_1", "check_name": "n", "file_path": "/a.tf",
            "file_line_range": [1, 2], "resource": "r", "severity": "HIGH"}]}})
        self.assertEqual(len(toolchain.parse_checkov(cv, "/r")), 1)
        kics = json.dumps({"queries": [{"query_id": "Q1",
                                        "query_name": "n",
                                        "severity": "MEDIUM",
                                        "files": [{"file_name": "a.tf",
                                                   "line": 2}]}]})
        self.assertEqual(len(toolchain.parse_kics(kics, "/r")), 1)
        ruff = json.dumps([{"code": "S103", "message": "m",
                            "filename": "/a.py",
                            "location": {"row": 1, "column": 1}}])
        self.assertEqual(toolchain.parse_ruff(ruff, "/r")[0].severity.value,
                         "MEDIUM")
        br = json.dumps({"findings": [{"rule_id": "r", "description": "d",
                                       "severity": "high",
                                       "filename": "/a.rb"}]})
        self.assertEqual(len(toolchain.parse_bearer(br, "/r")), 1)


class TestFullCoverageAiReport(unittest.TestCase):
    ENTRIES = [{"id": i, "severity": "HIGH" if i < 3 else "LOW",
                "tool": "semgrep", "rule": f"r{i}", "family": "x",
                "file": "a.py", "line": i, "cwe": "", "confidence": "MEDIUM",
                "message": "msg", "evidence": ""} for i in range(1, 13)]

    def test_all_ids_covered_deterministically(self):
        data = {"overview": "خلاصه", "overall_confidence": "medium",
                "online": False, "groups": [{
                    "title": "گ", "description": "د",
                    "finding_ids": [1, 999],
                    "chunk_ids": [1, 2, 3, 4, 5, 6, 7, 8],
                    "confidence": "medium"}]}
        md = check_run.build_ai_markdown("src.zip", self.ENTRIES, data,
                                         "llama-server")
        for i in range(1, 13):
            self.assertIn(f"#{i}", md)
        self.assertIn("یافته‌های بدون شرح هوش مصنوعی", md)
        self.assertNotIn("#999", md)
        self.assertIn("برچسب", md)

    def test_full_coverage_marker(self):
        data = {"overview": "خ", "overall_confidence": "high",
                "online": False, "groups": [{
                    "title": "همه", "description": "د", "finding_ids": [],
                    "chunk_ids": list(range(1, 13)), "confidence": "high"}]}
        md = check_run.build_ai_markdown("s", self.ENTRIES, data, "p")
        self.assertIn("۱۰۰٪", md)

    def test_ai_sections_chunking_and_coverage(self):
        orig_o, orig_g = check_run._ask_overview, check_run._ask_group
        calls = {"g": 0}

        def fo(ctx):
            return True, {"overview": "او", "overall_confidence": "medium"}, "stub"

        def fg(ctx, ids):
            calls["g"] += 1
            return True, {"title": f"گ{calls['g']}", "description": "توضیح کافی",
                          "finding_ids": ids, "confidence": "medium"}, "stub"
        check_run._ask_overview, check_run._ask_group = fo, fg
        try:
            ok, data, prov, err = check_run._ai_sections(self.ENTRIES)
        finally:
            check_run._ask_overview, check_run._ask_group = orig_o, orig_g
        self.assertTrue(ok)
        self.assertEqual(len(data["groups"]), 2)
        md = check_run.build_ai_markdown("s", self.ENTRIES, data, prov)
        self.assertIn("۱۰۰٪", md)

    def test_run_check_code_mode_without_ai(self):
        from pathlib import Path
        fix = Path(__file__).resolve().parent / "fixtures" / "fixable"
        tmp = Path(tempfile.mkdtemp(prefix="aegis-p2-e2e-"))
        out = tmp / "out"
        res = check_run.run_check(str(fix), str(out), use_ai=False)
        self.assertFalse(res["cancelled"])
        self.assertEqual(res["mode"], "code")
        md = (out / "raw-tools-report.md").read_text()
        self.assertIn("تشخیص و انتخاب ابزار", md)
        self.assertIn("ruff", md)
        self.assertIn("gosec", md)
        tools = {t["tool"]: t for t in res["per_tool"]}
        self.assertIn("ruff", tools)
        self.assertNotIn("gosec", tools)
        self.assertEqual(sorted(p.name for p in out.iterdir()),
                         ["raw-tools-report.md"])


if __name__ == "__main__":
    unittest.main()


class TestPhase3Regressions(unittest.TestCase):
    def test_bearer_severity_bucket_format(self):
        data = {"critical": [{"cwe_ids": ["798"],
                             "id": "javascript_express_hardcoded_secret",
                             "title": "Usage of hard-coded secret",
                             "line_number": 6, "filename": "app.js"}],
                "high": [], "low": []}
        fs = toolchain.parse_bearer(json.dumps(data), "/lab")
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].severity.value, "CRITICAL")
        self.assertEqual(fs[0].cwe, "CWE-798")
        self.assertEqual(fs[0].file, "app.js")

    def test_collect_skips_native_osv(self):
        import threading
        ev = threading.Event()
        ev.set()
        rows = check_run._collect(tempfile.mkdtemp(), ev, None)
        self.assertTrue(rows)
        self.assertNotIn("osv-scanner", [t["tool"] for t in rows])
        self.assertEqual(rows[0]["state"], "CANCELLED")

    def test_subfinder_never_gets_removed_flag(self):
        src = open("core/web_runner.py", encoding="utf-8").read()
        self.assertNotIn("-max-time", src)
        self.assertIn('"/ssl"', src)
