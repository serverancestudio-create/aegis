"""Evidence Manager: local, minimal, traceable evidence with hashes and
redaction. Raw secrets are never stored in DB previews or reports."""
from __future__ import annotations

import hashlib
import os
import shutil
import uuid
from typing import Optional

from core import config
from security.redaction import redact_headers, redact_text
from storage import repositories as repo

MAX_FILE_BYTES = 5 * 1024 * 1024
TEXT_PREVIEW_BYTES = 50 * 1024


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def add_note(program_id: int, finding_id: Optional[int], text: str) -> int:
    red = redact_text(text)[:4000]
    eid = repo.add_evidence(program_id, finding_id, "note",
                            redacted_text=red)
    if finding_id:
        repo.append_evidence_ref(finding_id, eid)
    return eid


def add_file(program_id: int, finding_id: Optional[int], src_path: str,
             kind: str = "file") -> int:
    if not os.path.isfile(src_path):
        raise FileNotFoundError(src_path)
    if os.path.getsize(src_path) > MAX_FILE_BYTES:
        raise ValueError("evidence file too large (max 5 MB)")
    ext = os.path.splitext(src_path)[1][:12]
    name = f"{uuid.uuid4().hex}{ext}"
    dest = config.evidence_dir() / name
    shutil.copyfile(src_path, dest)
    try:
        os.chmod(dest, 0o600)           # evidence is user-private
    except OSError:
        pass
    digest = sha256_file(str(dest))
    preview = ""
    try:
        with open(dest, "rb") as fh:
            raw = fh.read(TEXT_PREVIEW_BYTES)
        preview = redact_text(raw.decode("utf-8", errors="ignore"))[:4000]
    except OSError:
        pass
    eid = repo.add_evidence(program_id, finding_id, kind, path=name,
                            sha256=digest, redacted_text=preview)
    if finding_id:
        repo.append_evidence_ref(finding_id, eid)
    return eid


def add_http_exchange(program_id: int, finding_id: Optional[int],
                      method: str, url: str, status: int, headers: dict,
                      body_snippet: str, tool: str = "aegis") -> int:
    """Record a (redacted) authorized HTTP exchange as evidence."""
    safe_headers = redact_headers(headers or {})
    lines = [f"{method} {url}", f"status: {status}"]
    lines += [f"{k}: {v}" for k, v in safe_headers.items()]
    lines.append("---")
    lines.append(redact_text((body_snippet or "")[:1500]))
    eid = repo.add_evidence(program_id, finding_id, "request_response",
                            redacted_text="\n".join(lines)[:4000],
                            tool=tool)
    if finding_id:
        repo.append_evidence_ref(finding_id, eid)
    return eid
