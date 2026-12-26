"""Tiny synchronous event bus (used by orchestrator and GUI hooks)."""
from __future__ import annotations

from typing import Callable, Dict, List


class EventBus:
    def __init__(self):
        self._subs: Dict[str, List[Callable]] = {}

    def on(self, topic: str, fn: Callable) -> None:
        self._subs.setdefault(topic, []).append(fn)

    def emit(self, topic: str, payload=None) -> None:
        for fn in self._subs.get(topic, []):
            try:
                fn(payload)
            except Exception:
                pass  # listeners must never break the workflow
