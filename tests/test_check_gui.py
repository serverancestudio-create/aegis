"""Tests for the minimal GUI flow: check_run pipeline + widget layout."""
import hashlib
import os
import shutil
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path

os.environ.setdefault("AEGIS_DATA_DIR", tempfile.mkdtemp(prefix="aegis-chk-"))
os.environ.setdefault("AEGIS_CONFIG_DIR", tempfile.mkdtemp(prefix="aegis-chkc-"))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

HERE = Path(__file__).resolve().parent
FIXABLE = HERE / "fixtures" / "fixable"


def _sha(p) -> str:
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def _zip_dir(src: Path, dst: Path) -> Path:
    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(src.rglob("*")):
            if p.is_file():
                z.write(p, p.relative_to(src))
    return dst


class TestCheckRun(unittest.TestCase):
    """core.check_run: all tools -> exactly the two report files."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="aegis-chk-t-"))
        self.zip = _zip_dir(FIXABLE, self.tmp / "project.zip")
        self.out = self.tmp / "out"

    @unittest.skipUnless(shutil.which("semgrep") and shutil.which("bandit"), "external scanners not installed")
    def test_raw_report_no_ai(self):
        from core import check_run
        before = _sha(self.zip)
        msgs = []
        res = check_run.run_check(str(self.zip), str(self.out),
                                  progress=msgs.append, use_ai=False)
        self.assertFalse(res["cancelled"])
        self.assertFalse(res["ai_ok"])
        files = sorted(p.name for p in self.out.iterdir())
        self.assertEqual(files, ["raw-tools-report.md"])
        md = (self.out / "raw-tools-report.md").read_text()
        self.assertIn("گزارش خام ابزارها", md)
        self.assertIn("وضعیت ابزارها", md)
        self.assertIn("تشخیص و انتخاب ابزار", md)
        self.assertIn("### semgrep", md)
        self.assertIn("py-deser-yaml-unsafe", md)
        self.assertIn("aegis-taint", md)
        self.assertNotIn("گزارش ساختاریافته هوش مصنوعی", md)
        self.assertEqual(_sha(self.zip), before, "original zip modified!")
        self.assertTrue(any("semgrep" in m for m in msgs))

    def test_ai_report_structured_with_stub(self):
        from core import check_run

        def fake_sections(entries, progress=None):
            ids = [e["id"] for e in entries]
            return (True, {"overview": "نمای کلی تست", "overall_confidence":
                           "high", "online": False,
                           "groups": [{"title": "گروه تست", "description":
                                       "توصیف تست", "finding_ids": ids,
                                       "chunk_ids": ids, "confidence": "high"}]
                           if ids else []}, "fake-local", "")
        orig = check_run._ai_sections
        check_run._ai_sections = fake_sections
        try:
            res = check_run.run_check(str(self.zip), str(self.out),
                                      use_ai=True)
        finally:
            check_run._ai_sections = orig
        files = sorted(p.name for p in self.out.iterdir())
        self.assertEqual(files, ["ai-structured-report.md",
                                 "raw-tools-report.md"])
        self.assertTrue(res["ai_ok"])
        md = (self.out / "ai-structured-report.md").read_text()
        self.assertIn("گزارش ساختاریافته هوش مصنوعی", md)
        self.assertIn("## نمای کلی", md)
        self.assertIn("نمای کلی تست", md)
        self.assertIn("fake-local", md)
        self.assertIn("گروه تست", md)
        self.assertIn("توصیف تست", md)
        self.assertIn("| #1 |", md)
        self.assertIn("۱۰۰٪", md)

    def test_ai_failure_still_writes_two_files(self):
        from core import check_run
        orig = check_run._ai_sections
        check_run._ai_sections = lambda entries, progress=None: (
            False, "no provider", "none", "no provider")
        try:
            res = check_run.run_check(str(self.zip), str(self.out),
                                      use_ai=True)
        finally:
            check_run._ai_sections = orig
        self.assertFalse(res["ai_ok"])
        md = (self.out / "ai-structured-report.md").read_text()
        self.assertIn("ناموفق", md)
        self.assertTrue((self.out / "raw-tools-report.md").is_file())

    def test_cancel_writes_nothing(self):
        from core import check_run
        ev = threading.Event()
        ev.set()
        res = check_run.run_check(str(self.zip), str(self.out), cancel=ev)
        self.assertTrue(res["cancelled"])
        self.assertEqual(list(self.out.iterdir()), [])


class TestMinimalGuiLayout(unittest.TestCase):
    """The page has ONLY: source picker, check+stop, output picker, progress."""

    @classmethod
    def setUpClass(cls):
        try:
            from PySide6.QtWidgets import QApplication
        except Exception as e:      # pragma: no cover
            raise unittest.SkipTest(f"PySide6 unavailable: {e}")
        cls.app = QApplication.instance() or QApplication([])

    def test_only_allowed_widgets(self):
        from PySide6.QtWidgets import (QAbstractButton, QLabel, QLineEdit,
                                       QProgressBar, QPlainTextEdit)
        from ui.main_window import MainWindow
        w = MainWindow()
        try:
            buttons = sorted(b.text() for b in w.findChildren(QAbstractButton))
            self.assertEqual(buttons, sorted([
                "انتخاب…", "بررسی کردن", "توقف", "انتخاب پوشه خروجی"]))
            self.assertEqual(len(w.findChildren(QLineEdit)), 2)
            self.assertEqual(len(w.findChildren(QLabel)), 0)
            self.assertEqual(len(w.findChildren(QPlainTextEdit)), 1)
            self.assertEqual(len(w.findChildren(QProgressBar)), 1)
            self.assertEqual(w.centralWidget().layout().count(), 5)
            self.assertLessEqual(w.maximumWidth(), 1366)
            self.assertLessEqual(w.maximumHeight(), 768)
            self.assertFalse(w.btn_stop.isEnabled())
        finally:
            w.close()


if __name__ == "__main__":
    unittest.main()
