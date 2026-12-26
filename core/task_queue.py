"""Sequential cancellable task queue (keeps resource use predictable on
a low-RAM CPU-only laptop: one heavy job at a time)."""
from __future__ import annotations

import threading
import time
from typing import Callable, List, Tuple


class TaskQueue:
    def __init__(self, progress: Callable[[str, str], None] | None = None):
        self._tasks: List[Tuple[str, Callable[[threading.Event], object]]] = []
        self.cancel_event = threading.Event()
        self._progress = progress or (lambda *_: None)

    def add(self, name: str, fn: Callable[[threading.Event], object]) -> None:
        self._tasks.append((name, fn))

    def cancel(self) -> None:
        self.cancel_event.set()

    def run(self) -> List[Tuple[str, str, object]]:
        """Run tasks in order. Returns [(name, 'done'|'cancelled'|'failed', result)]."""
        out = []
        from security import emergency
        for name, fn in self._tasks:
            if self.cancel_event.is_set() or emergency.is_set():
                out.append((name, "cancelled", None))
                self._progress(name, "CANCELLED")
                continue
            self._progress(name, "RUNNING")
            try:
                res = fn(self.cancel_event)
                out.append((name, "done", res))
                self._progress(name, "DONE")
            except Exception as e:
                out.append((name, "failed", f"{type(e).__name__}: {e}"))
                self._progress(name, "FAILED")
            time.sleep(0)  # yield
        return out
