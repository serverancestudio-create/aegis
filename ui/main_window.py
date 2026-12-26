"""AEGIS GUI — minimal single page (Persian, right-to-left).

ONLY these elements exist on the page:

  top    : (1) pick a folder / file / ZIP
           (2) "Check" and "Stop" buttons
           (3) pick the output folder
  bottom : progress display (bar + log) — nothing else.

Pressing "Check" runs every static tool (incl. taint-lite) and writes
EXACTLY two files into the output folder:
  raw-tools-report.md      raw per-tool findings, no AI involved
  ai-structured-report.md  structured AI report built from the raw findings

No auto-fix, no suggestions, no code modification. The scanned code is
never executed and never leaves the machine.
"""
from __future__ import annotations

import os

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QApplication, QFileDialog, QHBoxLayout,
                               QLineEdit, QMainWindow, QMenu, QMessageBox,
                               QPlainTextEdit, QProgressBar, QPushButton,
                               QVBoxLayout, QWidget)

from core.config import APP_VERSION
from ui.workers import CheckWorker

MAX_W, MAX_H = 1366, 740          # never larger than the laptop screen


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"AEGIS v{APP_VERSION}")
        self.resize(960, 600)
        self.setMaximumSize(MAX_W, MAX_H)
        self.setLayoutDirection(Qt.RightToLeft)
        self.worker = None

        root = QWidget()
        self.setCentralWidget(root)
        lay = QVBoxLayout(root)
        lay.setContentsMargins(14, 12, 14, 12)
        lay.setSpacing(8)

        # ---- input selection: pick folder / file / ZIP ----
        r1 = QHBoxLayout()
        self.src_edit = QLineEdit()
        self.src_edit.setPlaceholderText("مسیر پوشه، فایل یا ZIP …")
        self.btn_src = QPushButton("انتخاب…")
        self.btn_src.clicked.connect(self._pick_source)
        r1.addWidget(self.src_edit, 1)
        r1.addWidget(self.btn_src)
        lay.addLayout(r1)

        # ---- check / stop buttons ----
        r2 = QHBoxLayout()
        self.btn_start = QPushButton("بررسی کردن")
        self.btn_start.setStyleSheet(
            "QPushButton{background:#1f6fb2;color:white;padding:8px 22px;"
            "font-size:14px;border-radius:5px;}"
            "QPushButton:disabled{background:#999;}")
        self.btn_start.clicked.connect(self._start)
        self.btn_stop = QPushButton("توقف")
        self.btn_stop.setEnabled(False)
        self.btn_stop.clicked.connect(self._stop)
        r2.addWidget(self.btn_start)
        r2.addWidget(self.btn_stop)
        r2.addStretch(1)
        lay.addLayout(r2)

        # ---- output selection: pick output folder ----
        r3 = QHBoxLayout()
        self.out_edit = QLineEdit()
        self.out_edit.setPlaceholderText("پوشه خروجی گزارش‌ها …")
        self.btn_out = QPushButton("انتخاب پوشه خروجی")
        self.btn_out.clicked.connect(self._pick_out)
        r3.addWidget(self.out_edit, 1)
        r3.addWidget(self.btn_out)
        lay.addLayout(r3)

        # ---- bottom: progress display only ----
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setValue(0)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        lay.addWidget(self.bar)
        lay.addWidget(self.log, 1)

    # ---------- picking ----------
    def _pick_source(self):
        menu = QMenu(self)
        a_dir = menu.addAction("پوشه…")
        a_file = menu.addAction("فایل…")
        a_zip = menu.addAction("فایل ZIP…")
        act = menu.exec(self.btn_src.mapToGlobal(
            self.btn_src.rect().bottomLeft()))
        path = ""
        if act is a_dir:
            path = QFileDialog.getExistingDirectory(self, "انتخاب پوشه")
        elif act is a_file:
            path, _ = QFileDialog.getOpenFileName(
                self, "انتخاب فایل", "", "همهٔ فایل‌ها (*)")
        elif act is a_zip:
            path, _ = QFileDialog.getOpenFileName(
                self, "انتخاب فایل ZIP", "", "ZIP (*.zip)")
        if path:
            self.src_edit.setText(path)

    def _pick_out(self):
        d = QFileDialog.getExistingDirectory(self, "انتخاب پوشه خروجی")
        if d:
            self.out_edit.setText(d)

    # ---------- progress ----------
    def _append(self, text: str):
        self.log.appendPlainText(str(text))
        sb = self.log.verticalScrollBar()
        sb.setValue(sb.maximum())

    # ---------- actions ----------
    def _start(self):
        if self.worker is not None and self.worker.isRunning():
            return
        src = self.src_edit.text().strip().strip('"')
        out = self.out_edit.text().strip().strip('"')
        is_url = src.lower().startswith(("http://", "https://"))
        if not src or (not is_url and not os.path.exists(src)):
            QMessageBox.warning(self, "مسیر",
                                "ابتدا یک پوشه، فایل، ZIP یا آدرس http(s) معتبر "
                                "انتخاب یا وارد کنید.")
            return
        if is_url:
            from urllib.parse import urlparse
            if not urlparse(src).hostname:
                QMessageBox.warning(self, "آدرس", "آدرس وب معتبر نیست.")
                return
        if not out:
            QMessageBox.warning(self, "پوشه خروجی",
                                "ابتدا پوشه خروجی گزارش‌ها را انتخاب کنید.")
            return
        try:
            os.makedirs(out, exist_ok=True)
        except OSError as e:
            QMessageBox.warning(self, "پوشه خروجی",
                                f"ساخت پوشه خروجی ممکن نشد: {e}")
            return
        self.log.clear()
        self.bar.setRange(0, 0)             # busy indicator
        self.btn_start.setEnabled(False)
        self.btn_stop.setEnabled(True)
        self.btn_src.setEnabled(False)
        self.btn_out.setEnabled(False)
        self._append(f"منبع: {src}")
        self._append(f"پوشه خروجی: {out}")
        self.worker = CheckWorker(src, out)
        self.worker.progress.connect(self._append)
        self.worker.done.connect(self._finished)
        self.worker.failed.connect(self._failed)
        self.worker.start()

    def _stop(self):
        if self.worker is not None and self.worker.isRunning():
            self.btn_stop.setEnabled(False)
            self._append("درخواست توقف…")
            self.worker.cancel()

    def _set_idle(self):
        self.btn_start.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.btn_src.setEnabled(True)
        self.btn_out.setEnabled(True)

    def _finished(self, res: dict):
        self._set_idle()
        self.bar.setRange(0, 100)
        self.bar.setValue(100)
        if res.get("cancelled"):
            self._append("بررسی متوقف شد؛ گزارشی نوشته نشد.")
            return
        self._append(f"پایان بررسی — {res.get('findings', 0)} یافته")
        self._append(f"گزارش خام ابزارها: {res.get('raw_report')}")
        if res.get("ai_report") and res.get("ai_ok"):
            self._append("گزارش ساختاریافته هوش مصنوعی: "
                         f"{res.get('ai_report')}")
        elif res.get("ai_report"):
            self._append("گزارش هوش مصنوعی تولید نشد: "
                         f"{res.get('error', '')}")
        else:
            self._append("گزارش هوش مصنوعی درخواست نشده بود.")

    def _failed(self, msg: str):
        self._set_idle()
        self.bar.setRange(0, 100)
        self.bar.setValue(0)
        self._append(f"خطا: {msg}")
        QMessageBox.critical(self, "خطا", msg)

    def closeEvent(self, event):
        if self.worker is not None and self.worker.isRunning():
            self.worker.cancel()
            self.worker.wait(3000)
        event.accept()


def run_gui() -> int:
    app = QApplication.instance() or QApplication([])
    w = MainWindow()
    w.show()
    return app.exec()
