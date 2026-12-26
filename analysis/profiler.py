"""Project profiling for `aegis audit-zip` (static, read-only)."""
from __future__ import annotations

import os
import re
from collections import Counter

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "dist", "build",
             "__pycache__", ".idea", "vendor", "target", ".next"}
LANG_BY_EXT = {
    ".py": "Python", ".js": "JavaScript", ".mjs": "JavaScript",
    ".ts": "TypeScript", ".jsx": "JavaScript", ".tsx": "TypeScript",
    ".php": "PHP", ".rb": "Ruby", ".go": "Go", ".java": "Java",
    ".cs": "C#", ".c": "C", ".h": "C/C++", ".cpp": "C++", ".sh": "Shell",
    ".yml": "YAML", ".yaml": "YAML", ".json": "JSON", ".html": "HTML",
    ".sql": "SQL", ".tf": "Terraform",
}
FW_MARKERS = {
    "Flask": [r"from flask import", r"Flask\(__name__\)"],
    "Django": [r"from django\b", r"DJANGO_SETTINGS_MODULE"],
    "FastAPI": [r"from fastapi import", r"FastAPI\("],
    "Express": [r"require\(['\"]express['\"]\)", r"from ['\"]express['\"]"],
    "React": [r"from ['\"]react['\"]", r"require\(['\"]react['\"]\)"],
    "Spring": [r"@SpringBootApplication", r"org\.springframework"],
    "Laravel": [r"laravel/framework", r"Illuminate\\"],
}
MANIFESTS = ("requirements.txt", "setup.py", "pyproject.toml", "package.json",
             "composer.json", "go.mod", "pom.xml", "Gemfile", "Dockerfile",
             "docker-compose.yml", "Cargo.toml")
ENTRY_NAMES = {"manage.py", "app.py", "main.py", "wsgi.py", "asgi.py",
               "server.js", "index.js", "main.go", "index.php", "server.py",
               "run.py"}
RISKY_NAMES = {".env", "settings.py", ".npmrc", ".pypirc", "id_rsa",
               "credentials.json", "secrets.yaml", "secrets.yml",
               "docker-compose.yml", "dockerfile"}
CODE_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".php", ".rb", ".go",
             ".java", ".c", ".cpp", ".sh"}
MAX_FILES = 20000


def profile(root: str) -> dict:
    langs = Counter()
    files = 0
    loc = 0
    found_fw: dict = {}
    manifests, entries, risky = [], [], []
    tests = False
    scanned = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fn in sorted(filenames):
            files += 1
            if files > MAX_FILES:
                break
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, root)
            base = fn.lower()
            ext = os.path.splitext(base)[1]
            if ext in LANG_BY_EXT:
                langs[LANG_BY_EXT[ext]] += 1
            if base in MANIFESTS and rel.count(os.sep) == 0:
                manifests.append(rel)
            if fn in ENTRY_NAMES and rel.count(os.sep) <= 1:
                entries.append(rel)
            if (base in RISKY_NAMES or base.endswith(".pem")
                    or base.endswith(".key")):
                risky.append(rel)
            if (rel.startswith("tests" + os.sep) or rel.startswith("test" + os.sep)
                    or base.startswith("test_")):
                tests = True
            if ext in CODE_EXTS and scanned < 2_000_000:
                try:
                    if os.path.getsize(p) > 200_000:
                        continue
                    with open(p, encoding="utf-8", errors="ignore") as fh:
                        txt = fh.read()
                except OSError:
                    continue
                scanned += len(txt)
                loc += txt.count("\n") + 1
                for fw, pats in FW_MARKERS.items():
                    if fw not in found_fw and any(re.search(pt, txt)
                                                  for pt in pats):
                        found_fw[fw] = rel
    return {
        "files": files,
        "languages": dict(langs.most_common()),
        "frameworks": found_fw,
        "entry_points": entries[:12],
        "manifests": sorted(set(manifests)),
        "risky_files": risky[:12],
        "has_tests": tests,
        "loc_est": loc,
    }


def profile_markdown(pr: dict) -> str:
    L = ["## Project profile", ""]
    L.append(f"- Files: **{pr['files']}** · estimated LOC: **{pr['loc_est']}**"
             f" · tests present: **{'yes' if pr['has_tests'] else 'no'}**")
    langs = ", ".join(f"{k} ({v})" for k, v in pr["languages"].items()) or "none"
    L.append(f"- Languages: {langs}")
    fw = ", ".join(f"{k} (`{v}`)" for k, v in pr["frameworks"].items()) or "none detected"
    L.append(f"- Frameworks (heuristic): {fw}")
    L.append(f"- Entry points: {', '.join('`%s`' % e for e in pr['entry_points']) or 'none'}")
    L.append(f"- Manifests: {', '.join('`%s`' % m for m in pr['manifests']) or 'none'}")
    L.append(f"- Sensitive files to review: "
             f"{', '.join('`%s`' % r for r in pr['risky_files']) or 'none'}")
    L.append("")
    return "\n".join(L)
