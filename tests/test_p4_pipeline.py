"""Tests: taint-lite, audit-zip pipeline, sandbox-verified fixes."""
import hashlib
import os
import shutil
import tempfile
import unittest
import zipfile
from pathlib import Path

os.environ.setdefault("AEGIS_DATA_DIR", tempfile.mkdtemp(prefix="aegis-p4-"))
os.environ.setdefault("AEGIS_CONFIG_DIR", tempfile.mkdtemp(prefix="aegis-p4c-"))

from core import config  # noqa: E402
from storage import database  # noqa: E402

HERE = Path(__file__).resolve().parent
FIXABLE = HERE / "fixtures" / "fixable"


def setUpModule():
    if not Path(config.db_path()).exists():
        database.init_db(config.db_path())


def _sha(p) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def _zip_dir(src: Path, dst: Path) -> Path:
    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(src.rglob("*")):
            if p.is_file():
                z.write(p, p.relative_to(src))
    return dst


class TestTaintLite(unittest.TestCase):
    """source->sink flow detected with a path (source line -> sink line)."""

    SRC = (
        "def search(conn, request):\n"            # 1
        "    q = request.args.get('q')\n"         # 2 source
        "    sql = f\"SELECT * FROM t WHERE a='{q}'\"\n"  # 3
        "    conn.cursor().execute(sql)\n"        # 4 sink
        "\n"
        "def ping(request):\n"                    # 6
        "    host = request.args.get('host')\n"   # 7 source
        "    subprocess.run(f'ping {host}', shell=True)\n"  # 8 sink
    )

    def test_sqli_and_cmdi_with_path(self):
        from analysis import taint
        fs = taint.scan_source(self.SRC, "app.py")
        rules = {f.rule: f for f in fs}
        self.assertIn("taint-sqli", rules)
        self.assertIn("taint-cmdi", rules)
        sqli = rules["taint-sqli"]
        self.assertEqual(sqli.line, 4)
        self.assertIn("line 2", sqli.evidence)
        self.assertIn("line 4", sqli.evidence)
        self.assertEqual(sqli.cwe, "CWE-89")

    def test_clean_code_no_findings(self):
        from analysis import taint
        src = ("def f(x):\n"
               "    sql = 'SELECT 1'\n"
               "    cur.execute(sql)\n")
        self.assertEqual(taint.scan_source(src, "ok.py"), [])


class TestAuditZipPipeline(unittest.TestCase):
    """ZIP -> profile/scans/taint -> report pack -> verified fix."""

    def _run(self, src_dir: Path):
        from core.audit_pipeline import run_audit_zip
        tmp = Path(tempfile.mkdtemp(prefix="aegis-e2e-"))
        zp = _zip_dir(src_dir, tmp / "project.zip")
        before = _sha(zp)
        out = tmp / "out"
        res = run_audit_zip(str(zp), str(out), use_ai=False, do_fix=True)
        return zp, before, out, res

    @unittest.skipUnless(shutil.which("semgrep") and shutil.which("bandit"), "external scanners not installed")
    def test_e2e_fixable_zip(self):
        zp, before, out, res = self._run(FIXABLE)
        # report pack
        for name in ("report.md", "report.html", "findings.json",
                     "manifest.json"):
            self.assertTrue((out / name).is_file(), name)
        md = (out / "report.md").read_text()
        self.assertIn("Project profile", md)
        self.assertIn("Frameworks", md)
        cats = {str(f.get("category")) for f in res["findings"]}
        self.assertIn("deserialization", cats)      # yaml.load
        self.assertIn("sqli", cats)                 # taint-lite path
        self.assertTrue(any(f.get("source_tool") == "aegis-taint"
                            for f in res["findings"]))
        # verified fix on a COPY, original untouched
        verified = [r for r in res["fixes"]
                    if r.get("status") == "fixed-verified"]
        self.assertTrue(verified, res["fixes"])
        self.assertIn("yaml.safe_load", verified[0]["diff"])
        self.assertEqual(_sha(zp), before, "original zip was modified!")
        self.assertTrue((out / "fixes.patch").is_file())
        fz = out / "fixed-project.zip"
        self.assertTrue(fz.is_file())
        with zipfile.ZipFile(fz) as z:
            fixed_app = z.read("app.py").decode()
        self.assertIn("yaml.safe_load(", fixed_app)
        self.assertNotIn("yaml.load(", fixed_app)
        manifest = (out / "manifest.json").read_text()
        self.assertIn("fixed-project.zip", manifest)

    def test_unfixable_finding_is_manual(self):
        _, _, out, res = self._run(FIXABLE)
        sqli = [r for r in res["fixes"]
                if "sqli" in str(r.get("title", ""))]
        for r in sqli:
            self.assertEqual(r.get("status"), "manual")


class TestAuditZipClean(unittest.TestCase):
    """clean project zip -> pack with no HIGH findings and no fixes."""

    def test_clean_zip(self):
        clean = HERE / "fixtures" / "clean"
        if not clean.is_dir():
            self.skipTest("clean fixture missing")
        from core.audit_pipeline import run_audit_zip
        tmp = Path(tempfile.mkdtemp(prefix="aegis-clean-"))
        zp = _zip_dir(clean, tmp / "clean.zip")
        out = tmp / "out"
        res = run_audit_zip(str(zp), str(out), use_ai=False, do_fix=True)
        self.assertTrue((out / "report.md").is_file())
        highs = [f for f in res["findings"]
                 if str(f.get("severity")).upper() in ("HIGH", "CRITICAL")]
        self.assertEqual(highs, [])
        self.assertFalse((out / "fixed-project.zip").exists())


if __name__ == "__main__":
    unittest.main()
