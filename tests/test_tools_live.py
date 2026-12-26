"""Live tests for the newly installed tools (skip when a tool is absent)."""
import shutil
import unittest
from pathlib import Path

from core.orchestrator import doctor_tools
from scanners.missing_tools import (CppcheckScanner, FlawfinderScanner,
                                    ShellcheckScanner)

FIX = Path(__file__).resolve().parent / "fixtures"


def _res(scanner, sub):
    r = scanner.run(str(FIX / sub), None, target=None)
    return r


@unittest.skipUnless(shutil.which("cppcheck"), "cppcheck not installed")
class TestCppcheckLive(unittest.TestCase):
    def test_finds_array_oob_and_records_cwe(self):
        r = _res(CppcheckScanner(), "vuln_c")
        self.assertEqual(r.status, "CHECKED")
        rules = {f.rule for f in r.findings}
        self.assertIn("arrayIndexOutOfBounds", rules)
        oob = [f for f in r.findings if f.rule == "arrayIndexOutOfBounds"][0]
        self.assertEqual(oob.cwe, "CWE-788")
        self.assertEqual(oob.severity.value, "MEDIUM")
        self.assertEqual(oob.line, 7)

    def test_clean_c_has_no_error(self):
        r = CppcheckScanner().run(str(FIX / "vuln_c"), None,
                                  target=str(FIX / "clean" / "app.py"))
        # (target is python: scanner simply reports nothing; no crash)
        self.assertIn(r.status, ("CHECKED", "FAILED"))


@unittest.skipUnless(shutil.which("shellcheck"), "shellcheck not installed")
class TestShellcheckLive(unittest.TestCase):
    def test_finds_sc2086_and_sc2006(self):
        r = _res(ShellcheckScanner(), "vuln_sh")
        self.assertEqual(r.status, "CHECKED")
        rules = {f.rule for f in r.findings}
        self.assertIn("SC2086", rules)
        self.assertIn("SC2006", rules)


@unittest.skipUnless(shutil.which("flawfinder"), "flawfinder not installed")
class TestFlawfinderLive(unittest.TestCase):
    def test_strcpy_high_cwe120(self):
        r = _res(FlawfinderScanner(), "vuln_c")
        self.assertEqual(r.status, "CHECKED")
        high = [f for f in r.findings if f.severity.value == "HIGH"]
        self.assertTrue(high, [f.message for f in r.findings])
        top = high[0]
        self.assertEqual(top.cwe, "CWE-120")
        self.assertIn("buffer overflow", top.message.lower())


class TestDoctorReflectsInstalled(unittest.TestCase):
    def test_installed_tools_are_available(self):
        avail = {t["tool"]: t["available"] for t in doctor_tools()}
        for tool in ("cppcheck", "shellcheck", "flawfinder"):
            if shutil.which(tool):
                self.assertTrue(avail[tool], tool)
        # osv-scanner stays disabled by policy (network), always
        self.assertFalse(avail["osv-scanner"])


if __name__ == "__main__":
    unittest.main()
