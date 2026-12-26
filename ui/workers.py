"""Background worker for the minimal GUI: full check -> two report files."""
from __future__ import annotations

import threading

from PySide6.QtCore import QThread, Signal


class CheckWorker(QThread):
    """Runs core.check_run.run_check off the UI thread (cancel = Stop button)."""
    progress = Signal(str)          # one progress line
    done = Signal(object)           # result dict
    failed = Signal(str)

    def __init__(self, source: str, out_dir: str):
        super().__init__()
        self.source = source
        self.out_dir = out_dir
        self.cancel_event = threading.Event()

    def run(self):
        try:
            from core.check_run import run_check
            kw = {}
            src = self.source.strip()
            if src.lower().startswith(("http://", "https://")):
                # GUI web mode is always LIGHT and limited to the given host
                # (the user pasted this URL explicitly for an authorized check)
                from urllib.parse import urlparse
                host = urlparse(src).hostname or ""
                kw = {"authorized": True, "scopes": [host] if host else None}
            res = run_check(self.source, self.out_dir,
                            progress=lambda m: self.progress.emit(m),
                            cancel=self.cancel_event, **kw)
            self.done.emit(res)
        except Exception as e:
            self.failed.emit(f"{type(e).__name__}: {e}")

    def cancel(self):
        self.cancel_event.set()
