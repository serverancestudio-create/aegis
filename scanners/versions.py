"""Best-effort tool version strings for findings.source_version (cached)."""
from __future__ import annotations

import re
import shutil
import subprocess
from typing import Dict

_VERSION_CMDS = {
    "semgrep": ["semgrep", "--version", "--disable-version-check"],
    "bandit": ["bandit", "--version"],
    "gitleaks": ["gitleaks", "version"],
    "trivy": ["trivy", "--version"],
    "cppcheck": ["cppcheck", "--version"],
    "shellcheck": ["shellcheck", "--version"],
    "flawfinder": ["flawfinder", "--version"],
}
_cache: Dict[str, str] = {}


def tool_version(tool: str) -> str:
    if tool in _cache:
        return _cache[tool]
    v = ""
    cmd = _VERSION_CMDS.get(tool)
    if cmd and shutil.which(cmd[0]):
        try:
            out = subprocess.run(cmd, capture_output=True, text=True,
                                 timeout=15)
            text = ((out.stdout or "") + "\n" + (out.stderr or "")).strip()
            m = re.search(r"[Vv]ersion[:\s]+([\w.+-]+)", text)
            if m:
                v = m.group(1)
            else:
                m = re.search(r"(\d+\.\d+(?:\.\d+)?)", text)
                if m:
                    v = m.group(1)
                else:
                    v = text.splitlines()[0].strip()[:40] if text else ""
        except Exception:
            v = ""
    _cache[tool] = v
    return v


def version_map() -> Dict[str, str]:
    return {t: tool_version(t) for t in _VERSION_CMDS}
