"""Local sandbox helper: run a command in `unshare -rn` (own user+network
namespace, NO network, no sudo). Used only for user-approved local fixtures."""
from __future__ import annotations

import shutil
import subprocess
from typing import List, Optional, Tuple

from core.errors import SandboxUnavailable


def sandbox_available() -> bool:
    return shutil.which("unshare") is not None


def run_sandboxed(cmd: List[str], cwd: Optional[str] = None,
                  timeout: int = 120) -> Tuple[int, str]:
    if not sandbox_available():
        raise SandboxUnavailable("unshare not found")
    full = ["unshare", "-rn", "--", *cmd]
    r = subprocess.run(full, cwd=cwd, capture_output=True, text=True,
                       timeout=timeout)
    return r.returncode, (r.stdout or "") + (r.stderr or "")
