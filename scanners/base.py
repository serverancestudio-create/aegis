"""Scanner adapter contract (one adapter per tool, uniform interface)."""
from __future__ import annotations

import abc
import os
import shutil
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from core.models import Severity


@dataclass
class ScannerFinding:
    tool: str
    rule: str
    family: str
    file: str
    line: int
    severity: Severity
    cwe: str = ""
    confidence: str = ""
    evidence: str = ""
    message: str = ""


@dataclass
class ScannerRunResult:
    findings: List[ScannerFinding] = field(default_factory=list)
    status: str = "NOT_CHECKED"   # CHECKED | NOT_CHECKED | FAILED | CANCELLED
    reason: str = ""
    duration_s: float = 0.0


def rel_path(root: str, path: str) -> str:
    try:
        r = os.path.relpath(path, root)
        return os.path.basename(path) if r.startswith("..") else r
    except ValueError:
        return os.path.basename(path)


def which(tool: str) -> Optional[str]:
    return shutil.which(tool)


def run_subprocess(cmd: List[str], cwd: str, cancel, timeout: float,
                   ) -> Tuple[int, str, str]:
    """Run cmd; kill the whole process group on cancel/timeout."""
    env = dict(os.environ)
    env["LC_ALL"] = "C.UTF-8"
    env.pop("SEMGREP_SEND_METRICS", None)
    proc = subprocess.Popen(
        cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, errors="replace", env=env, start_new_session=True)
    # drain stdout/stderr continuously in threads so a child that
    # prints >64KB can never deadlock on a full pipe buffer.
    out_chunks: List[str] = []
    err_chunks: List[str] = []

    def _drain(stream, bucket):
        try:
            bucket.append(stream.read())
        except Exception:
            bucket.append("")

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks),
                             daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks),
                             daemon=True)
    t_out.start()
    t_err.start()
    deadline = time.monotonic() + timeout
    try:
        while True:
            if cancel is not None and cancel.is_set():
                _kill(proc)
                raise TimeoutError(f"{cmd[0]} cancelled")
            if proc.poll() is not None:
                break
            if time.monotonic() > deadline:
                _kill(proc)
                raise TimeoutError(f"{cmd[0]} timed out after {timeout:.0f}s")
            time.sleep(0.15)
        t_out.join(timeout=10)
        t_err.join(timeout=10)
        return (proc.returncode,
                out_chunks[0] if out_chunks else "",
                err_chunks[0] if err_chunks else "")
    finally:
        if proc.poll() is None:
            _kill(proc)
        for st in (proc.stdout, proc.stderr):
            try:
                st.close()
            except Exception:
                pass


def _kill(proc) -> None:
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


class BaseScanner(abc.ABC):
    name: str = "base"
    languages: List[str] = []
    wants_manifests: bool = False
    timeout: float = 180.0

    @abc.abstractmethod
    def availability(self) -> Tuple[bool, str]:
        """(ok, reason/how-to-install)."""

    @abc.abstractmethod
    def _scan(self, root: str, cancel, target: Optional[str]) -> ScannerRunResult:
        """Run the tool (only called when available)."""

    def run(self, root: str, cancel=None,
            target: Optional[str] = None) -> ScannerRunResult:
        ok, why = self.availability()
        if not ok:
            return ScannerRunResult(status="NOT_CHECKED", reason=why)
        t0 = time.monotonic()
        try:
            res = self._scan(root, cancel, target)
        except TimeoutError as e:
            return ScannerRunResult(status="FAILED", reason=str(e),
                                    duration_s=time.monotonic() - t0)
        except Exception as e:
            return ScannerRunResult(
                status="FAILED", reason=f"{type(e).__name__}: {e}",
                duration_s=time.monotonic() - t0)
        res.duration_s = time.monotonic() - t0
        return res
