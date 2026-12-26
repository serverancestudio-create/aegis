"""Local llama.cpp adapter: llama-server on 127.0.0.1 only (no internet).

Model discovery: AEGIS_MODEL env > config.local.json (gitignored).
Nothing is downloaded; if no model is configured, the AI features report
"unavailable" honestly.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import time
import urllib.request
from typing import Dict, List, Optional

from ai.provider import AIProvider
from core import config

PORT = 8124
CTX = 4096
THREADS = 4


class LocalAI(AIProvider):
    name = "llama-server"

    def __init__(self, port: int = PORT, ctx: int = CTX,
                 threads: int = THREADS):
        self.port = port
        self.ctx = ctx
        self.threads = threads
        self.model_path: Optional[str] = config.model_path_from_config() or None
        self.proc: Optional[subprocess.Popen] = None
        self.log_path = config.data_dir() / "llama-server.log"

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def is_up(self, timeout: float = 2.0) -> bool:
        try:
            with urllib.request.urlopen(f"{self.base}/health",
                                        timeout=timeout) as r:
                return r.status == 200
        except Exception:
            return False

    def available(self) -> bool:
        return bool(self.model_path and os.path.isfile(self.model_path))

    def start(self, wait_s: float = 90.0) -> bool:
        if not self.available():
            raise RuntimeError("no local model configured "
                               "(set AEGIS_MODEL or config.local.json)")
        if self.is_up():
            return True
        log = open(self.log_path, "ab")
        cmd = ["llama-server", "-m", self.model_path, "-c", str(self.ctx),
               "-t", str(self.threads), "--host", "127.0.0.1",
               "--port", str(self.port), "--no-webui"]
        self.proc = subprocess.Popen(cmd, stdout=log, stderr=log,
                                     start_new_session=True)
        t0 = time.monotonic()
        while time.monotonic() - t0 < wait_s:
            if self.proc.poll() is not None:
                raise RuntimeError(f"llama-server exited rc={self.proc.returncode}")
            if self.is_up():
                return True
            time.sleep(0.5)
        self.stop()
        raise RuntimeError("llama-server not healthy in time")

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
                self.proc.wait(timeout=10)
            except Exception:
                try:
                    os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                except Exception:
                    pass
        self.proc = None

    def complete(self, messages: List[Dict[str, str]],
                 max_tokens: int = 480) -> str:
        payload = {"messages": messages, "max_tokens": max_tokens,
                   "temperature": 0.1, "top_p": 0.8, "top_k": 20,
                   "repeat_penalty": 1.15, "cache_prompt": True}
        req = urllib.request.Request(
            f"{self.base}/v1/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=300) as r:
            data = json.loads(r.read().decode("utf-8"))
        try:
            return data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            return ""
