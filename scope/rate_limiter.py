"""Per-host token-bucket rate limiter with an injectable clock.

Programs declare `rate_limit_rps` (default 1.0). Burst is small (3) so we
never hammer an authorized target even accidentally.
"""
from __future__ import annotations

import threading
import time
from typing import Callable, Dict, Optional, Tuple


class RateLimiter:
    def __init__(self, rate_rps: float = 1.0, burst: int = 3,
                 clock: Callable[[], float] = time.monotonic):
        self.rate = max(0.01, float(rate_rps))
        self.burst = max(1, int(burst))
        self.clock = clock
        self._state: Dict[str, Tuple[float, float]] = {}  # host -> (tokens, ts)
        self._lock = threading.Lock()

    def _refill(self, host: str) -> Tuple[float, float]:
        tokens, ts = self._state.get(host, (float(self.burst), self.clock()))
        now = self.clock()
        tokens = min(float(self.burst), tokens + (now - ts) * self.rate)
        self._state[host] = (tokens, now)
        return tokens, now

    def try_acquire(self, host: str) -> float:
        """Consume a token if available (returns 0.0); otherwise return the
        seconds to wait (no token consumed)."""
        with self._lock:
            tokens, _ = self._refill(host)
            if tokens >= 1.0:
                self._state[host] = (tokens - 1.0, self.clock())
                return 0.0
            return (1.0 - tokens) / self.rate

    def acquire(self, host: str, cancel=None, max_wait: float = 30.0) -> bool:
        """Block until a token is available (respecting cancel). False if the
        required wait exceeds max_wait."""
        deadline = self.clock() + max_wait
        from security import emergency
        while True:
            if cancel is not None and cancel.is_set():
                return False
            if emergency.is_set():
                return False
            wait = self.try_acquire(host)
            if wait == 0.0:
                return True
            if self.clock() + wait > deadline:
                return False
            time.sleep(min(wait, 0.2))
