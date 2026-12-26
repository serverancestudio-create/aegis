"""Online OpenAI-compatible AI fallback — OPT-IN ONLY, key stays local.

Privacy note: when enabled, the minimal REDACTED finding context is sent to
the configured provider (never raw secrets: redaction runs before prompts).
The key is read from env AEGIS_ONLINE_KEY or config.local.json (gitignored,
chmod 600 after `aegis ai online ...`) and is never printed or logged.
"""
from __future__ import annotations

import json
import os
import urllib.request
from typing import Dict, List

from ai.provider import AIProvider
from core import config


def online_cfg() -> Dict[str, str]:
    cfg = config.local_config().get("online_ai") or {}
    return {
        "enabled": bool(cfg.get("enabled")) or
                   bool(os.environ.get("AEGIS_ONLINE_KEY")),
        "base_url": (os.environ.get("AEGIS_ONLINE_BASE")
                     or cfg.get("base_url") or "").rstrip("/"),
        "api_key": os.environ.get("AEGIS_ONLINE_KEY")
                   or cfg.get("api_key") or "",
        "model": os.environ.get("AEGIS_ONLINE_MODEL")
                 or cfg.get("model") or "",
    }


def save_online_config(base_url: str = "", model: str = "",
                       api_key: str = "", enabled: bool = True) -> str:
    """Persist the online-AI block in config.local.json (chmod 600)."""
    f = config.PROJECT_ROOT / "config.local.json"
    data = {}
    if f.exists():
        try:
            data = json.loads(f.read_text("utf-8"))
        except Exception:
            data = {}
    block = data.get("online_ai") or {}
    if base_url:
        block["base_url"] = base_url
    if model:
        block["model"] = model
    if api_key:
        block["api_key"] = api_key
    block["enabled"] = bool(enabled)
    data["online_ai"] = block
    f.write_text(json.dumps(data, ensure_ascii=False, indent=2), "utf-8")
    os.chmod(f, 0o600)
    return str(f)


class OnlineAI(AIProvider):
    name = "openai-compatible"

    def __init__(self):
        self.cfg = online_cfg()

    def available(self) -> bool:
        c = self.cfg
        return bool(c["enabled"] and c["base_url"] and c["api_key"]
                    and c["model"])

    def complete(self, messages: List[Dict[str, str]],
                 max_tokens: int = 480) -> str:
        payload = {"model": self.cfg["model"], "messages": messages,
                   "max_tokens": max_tokens, "temperature": 0.1}
        req = urllib.request.Request(
            f"{self.cfg['base_url']}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {self.cfg['api_key']}"},
            method="POST")
        with urllib.request.urlopen(req, timeout=120) as r:
            data = json.loads(r.read().decode("utf-8"))
        try:
            return data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            return ""
