"""Language / dependency-manifest detection by file extension."""
from __future__ import annotations

import os
from typing import List, Set, Tuple

EXT_LANG = {
    ".py": "python", ".js": "javascript", ".mjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".jsx": "javascript",
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp",
    ".hpp": "cpp", ".sh": "shell", ".bash": "shell", ".go": "go",
    ".java": "java", ".rb": "ruby", ".php": "php",
}
MANIFESTS = {"requirements.txt", "pyproject.toml", "Pipfile.lock",
             "poetry.lock", "package.json", "package-lock.json",
             "yarn.lock", "go.sum", "pom.xml", "Gemfile.lock"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv",
             ".tox", "dist", "build"}


def walk_files(root: str, cap: int = 50000) -> List[str]:
    out: List[str] = []
    for dp, dn, fn in os.walk(root, followlinks=False):
        dn[:] = [d for d in dn if d not in SKIP_DIRS and not d.startswith(".")]
        for n in fn:
            p = os.path.join(dp, n)
            if os.path.islink(p):
                continue
            out.append(os.path.relpath(p, root))
            if len(out) >= cap:
                return out
    return out


def detect(root: str) -> Tuple[Set[str], List[str], int]:
    langs: Set[str] = set()
    manifests: List[str] = []
    files = walk_files(root)
    for relp in files:
        ext = os.path.splitext(relp)[1].lower()
        if ext in EXT_LANG:
            langs.add(EXT_LANG[ext])
        if os.path.basename(relp).lower() in MANIFESTS:
            manifests.append(relp)
    return langs, sorted(manifests), len(files)
