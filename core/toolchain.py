"""Phase-2 integration: run external security tools safely and parse them
into the same ScannerFinding model as the built-in scanners.

Design rules:
- read-only static analysis of a LOCAL prepared root; never runs scanned code
- online-dependent tools are gated behind `online=True`
- every tool declares availability, argv builder, JSON parser, timeout
- secret values are redacted before they are stored anywhere
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from typing import Callable, Dict, List, Optional

from core.models import Severity
from scanners.base import ScannerFinding

HOME = os.path.expanduser("~")
_SEARCH = [os.path.join(HOME, ".local", "bin"), "/usr/local/bin", "/usr/bin"]
_DEFAULT_TIMEOUT = 420


def find_bin(name: str) -> Optional[str]:
    p = shutil.which(name)
    if p:
        return p
    for d in _SEARCH:
        cand = os.path.join(d, name)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def tool_version(name: str) -> str:
    path = find_bin(name)
    if not path:
        return ""
    for args in (["--version"], ["version"], ["-version"]):
        try:
            r = subprocess.run([path] + args, capture_output=True, text=True,
                               timeout=6)
            out = ((r.stdout or "") + " " + (r.stderr or "")).strip()
            if out and r.returncode == 0:
                line = out.splitlines()[0]
                return line[:60]
        except Exception:
            continue
    return "installed"


def _sev(s) -> Severity:
    return {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
            "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW,
            "INFO": Severity.INFO}.get(str(s or "").upper(), Severity.MEDIUM)


def _mk(tool, rule, family, sev, file, line, cwe, msg, ev="", conf="MEDIUM"):
    return ScannerFinding(tool=tool, rule=str(rule)[:80], family=family,
                          file=str(file)[:300], line=int(line or 0),
                          severity=_sev(sev), cwe=str(cwe or "")[:40],
                          confidence=str(conf or "MEDIUM").upper(),
                          message=str(msg)[:400], evidence=str(ev)[:400])


def _run(argv, cwd, cancel=None, timeout=_DEFAULT_TIMEOUT, env=None):
    from scanners.base import run_subprocess
    return run_subprocess(argv, cwd, cancel, timeout)


# ---------- parsers -------------------------------------------------------

def parse_sarif(text: str, root: str) -> List[ScannerFinding]:
    out = []
    try:
        data = json.loads(text)
    except Exception:
        return out
    lvl = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": "INFO"}
    for run in (data.get("runs") or []):
        rules = {}
        try:
            for r in (((run.get("tool") or {}).get("driver") or {})
                      .get("rules") or []):
                props = r.get("properties") or {}
                rules[r.get("id")] = props
        except Exception:
            pass
        for res in (run.get("results") or []):
            rid = res.get("ruleId") or "codeql"
            pl = (((res.get("locations") or [{}])[0] or {})
                  .get("physicalLocation") or {})
            uri = ((pl.get("artifactLocation") or {}).get("uri") or "")
            try:
                uri = os.path.relpath(uri, root) if uri and os.path.isabs(uri) else uri
            except Exception:
                pass
            line = ((pl.get("region") or {}).get("startLine") or 0)
            msg = ((res.get("message") or {}).get("text") or "")
            props = rules.get(rid) or {}
            cwe = props.get("tags") and ",".join(
                t for t in props.get("tags") if str(t).startswith("external/cwe")) or ""
            m = re.search(r"cwe-0*(\d+)", str(cwe), re.I)
            cwe = f"CWE-{m.group(1)}" if m else ""
            out.append(_mk("codeql", rid.split("/")[-1] if "/" in rid else rid,
                           "codeql", lvl.get(str(res.get("level") or ""), "LOW"),
                           uri, line, cwe, msg[:300]))
    return out


def parse_gosec(text: str, root: str) -> List[ScannerFinding]:
    out = []
    try:
        data = json.loads(text)
    except Exception:
        return out
    for it in (data.get("Issues") or []):
        cwe = it.get("cwe") or ""
        if isinstance(cwe, dict):
            cwe = cwe.get("id") or ""
            cwe = f"CWE-{cwe}" if cwe and "CWE" not in str(cwe) else str(cwe)
        rule = it.get("rule_id") or "gosec"
        out.append(_mk("gosec", rule, "go-static", it.get("severity"),
                       os.path.relpath(it.get("file", ""), root),
                       it.get("line"), cwe, it.get("details", ""),
                       str(it.get("code") or "")[:200],
                       it.get("confidence", "MEDIUM")))
    return out


def parse_brakeman(text: str, root: str) -> List[ScannerFinding]:
    out = []
    try:
        data = json.loads(text)
    except Exception:
        return out
    conf = {"High": "HIGH", "Medium": "MEDIUM", "Weak": "LOW"}
    for w in (data.get("warnings") or []):
        cwe = f"CWE-{w.get('cwe', '')}" if w.get("cwe") else ""
        out.append(_mk("brakeman", w.get("check_name") or w.get("warning_code"),
                       "rails", conf.get(w.get("confidence"), "MEDIUM"),
                       w.get("file", ""), w.get("line"), cwe,
                       f"{w.get('warning_type','')}: {w.get('message','')}",
                       "", w.get("confidence", "MEDIUM")))
    return out


def _walk_findings(obj):
    if isinstance(obj, dict):
        if isinstance(obj.get("findings"), list):
            yield from obj["findings"]
        for v in obj.values():
            yield from _walk_findings(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk_findings(v)


def parse_bearer(text: str, root: str) -> List[ScannerFinding]:
    out = []
    try:
        data = json.loads(text)
    except Exception:
        return out
    sev_map = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
               "low": "LOW", "warning": "LOW"}
    items = []
    if isinstance(data, dict) and any(k in data for k in sev_map):
        for k, arr in data.items():
            if k in sev_map and isinstance(arr, list):
                for f in arr:
                    items.append((sev_map[k], f))
    else:
        for f in _walk_findings(data):
            items.append((None, f))
    for sev, f in items:
        if not isinstance(f, dict):
            continue
        fn = f.get("filename") or f.get("file") or f.get("full_filename") or ""
        try:
            if fn and not os.path.isabs(fn):
                fn = os.path.join(root, fn)
            fn = os.path.relpath(fn, root) if fn else ""
        except Exception:
            pass
        line = f.get("line_number") or f.get("line") or 0
        cwes = f.get("cwe_ids") or []
        cwe = ("CWE-" + str(cwes[0])) if cwes else (f.get("cwe_id") or "")
        if cwe and not str(cwe).startswith("CWE"):
            cwe = "CWE-" + str(cwe)
        out.append(_mk("bearer", f.get("id") or f.get("rule_id") or "bearer",
                       "privacy-flow", sev or f.get("severity"), fn, line, cwe,
                       f.get("title") or f.get("description") or "",
                       str(f.get("snippet") or f.get("code") or "")[:200]))
    return out


def parse_detect_secrets(text: str, root: str) -> List[ScannerFinding]:
    out = []
    try:
        data = json.loads(text)
    except Exception:
        return out
    for fn, items in (data.get("results") or {}).items():
        rel = os.path.relpath(fn, root) if os.path.isabs(fn) else fn
        for it in items:
            out.append(_mk("detect-secrets", it.get("type") or "secret",
                           "secret", "HIGH", rel, it.get("line_number"),
                           "CWE-798", f"possible secret ({it.get('type')})"))
    return out


def parse_trufflehog(text: str, root: str) -> List[ScannerFinding]:
    from security.redaction import redact_text
    out = []
    for line in (text or "").splitlines():
        try:
            d = json.loads(line)
        except Exception:
            continue
        meta = ((d.get("SourceMetadata") or {}).get("Data") or {}).get("Filesystem") or {}
        f = meta.get("file", "") or d.get("SourceName", "")
        try:
            f = os.path.relpath(f, root) if f else ""
        except Exception:
            pass
        det = d.get("DetectorName") or d.get("DetectorType") or "secret"
        raw = redact_text(str(d.get("Raw") or ""))[:120]
        out.append(_mk("trufflehog", det, "secret", "HIGH", f,
                       meta.get("line") or 0, "CWE-798",
                       f"secret detected by {det}", raw))
    return out


def parse_osv(text: str, root: str) -> List[ScannerFinding]:
    out = []
    try:
        data = json.loads(text)
    except Exception:
        return out
    for res in (data.get("results") or []):
        src = (res.get("source") or {}).get("path") or ""
        for pk in (res.get("packages") or []):
            pkg = pk.get("package") or {}
            name = f"{pkg.get('name','?')}@{pkg.get('version','?')}"
            for v in (pk.get("vulnerabilities") or []):
                sev = "HIGH"
                for s in (v.get("severity") or []):
                    sc = str((s or {}).get("score") or "")
                    if sc == "" and s.get("type") == "CVSS_V3":
                        sc = "HIGH"
                out.append(_mk("osv-scanner", v.get("id") or "OSV", "dependency",
                               sev, src, 0, (v.get("id") if str(v.get("id","")).startswith("CVE") else ""),
                               f"{name}: {v.get('summary','')}"[:300],
                               f"aliases={','.join(v.get('aliases') or [])}"[:200]))
    return out


def parse_checkov(text: str, root: str) -> List[ScannerFinding]:
    out = []
    try:
        data = json.loads(text)
    except Exception:
        return out
    reports = data if isinstance(data, list) else [data]
    for rep in reports:
        if isinstance(rep, dict) and "results" in rep:
            rep = rep["results"]
        if not isinstance(rep, dict):
            continue
        for ck in (rep.get("failed_checks") or []):
            rng = ck.get("file_line_range") or [0, 0]
            out.append(_mk("checkov", ck.get("check_id") or "checkov",
                           "iac", ck.get("severity") or "MEDIUM",
                           ck.get("file_path", "").lstrip("/"),
                           rng[0] if rng else 0, "",
                           f"{ck.get('check_name','')} ({ck.get('resource','')})"))
    return out


def parse_kics(text: str, root: str) -> List[ScannerFinding]:
    out = []
    try:
        data = json.loads(text)
    except Exception:
        return out
    for q in (data.get("queries") or []):
        for f in (q.get("files") or []):
            out.append(_mk("kics", q.get("query_id") or q.get("query_name") or "kics",
                           "iac", q.get("severity") or "MEDIUM",
                           f.get("file_name", ""), f.get("line", 0),
                           q.get("cwe") if str(q.get("cwe", "")).startswith("CWE") else "",
                           q.get("query_name", ""), str(f.get("issue_type") or "")[:150]))
    return out


def parse_ruff(text: str, root: str) -> List[ScannerFinding]:
    out = []
    try:
        data = json.loads(text)
    except Exception:
        return out
    for d in data if isinstance(data, list) else []:
        code = str(d.get("code") or "")
        sev = "MEDIUM" if code.startswith(("S", "B")) else "LOW"
        fn = d.get("filename") or ""
        try:
            fn = os.path.relpath(fn, root) if fn else ""
        except Exception:
            pass
        out.append(_mk("ruff", code or "ruff", "code-quality", sev, fn,
                       (d.get("location") or {}).get("row"), "",
                       d.get("message", "")))
    return out


# ---------- executors ----------------------------------------------------

def _result(name, state, reason="", findings=None):
    return {"tool": name, "version": tool_version(name.split("-")[0] if name == "detect-secrets" else name),
            "state": state, "reason": reason, "findings": findings or []}


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""



_CQL_LANG = {"Python": "python", "JavaScript": "javascript",
             "TypeScript": "javascript", "Go": "go", "Java": "java",
             "C": "cpp", "C++": "cpp", "C/C++": "cpp",
             "C#": "csharp", "Ruby": "ruby"}


def run_codeql(root: str, langs, online: bool = False, cancel=None) -> Dict:
    """Complete CodeQL workflow: pack download -> database create -> analyze.
    Requires `online=True` because query packs are downloaded on first use."""
    binp = find_bin("codeql")
    if not binp:
        return _result("codeql", "NOT_CHECKED", "codeql نصب نیست")
    if not online:
        return _result("codeql", "NOT_CHECKED",
                       "تحلیل CodeQL نیازمند دانلود پک کوئری زبان است (--online)")
    ql = None
    for l in (langs or []):
        if l in _CQL_LANG:
            ql = _CQL_LANG[l]
            break
    if not ql:
        return _result("codeql", "NOT_CHECKED", "زبان پشتیبانی‌شدهٔ CodeQL یافت نشد")
    tmp = tempfile.mkdtemp(prefix="aegis-codeql-")
    try:
        rc, out, err = _run([binp, "pack", "download",
                             f"codeql/{ql}-queries", "--force"], root, cancel, 600)
        if rc != 0:
            return _result("codeql", "NOT_CHECKED",
                           f"دانلود پک کوئری ناموفق: {(err or out)[:160]}")
        db = os.path.join(tmp, "db")
        rc, out, err = _run([binp, "database", "create", db,
                             f"--language={ql}", f"--source-root={root}",
                             "--overwrite"], root, cancel, 600)
        if rc != 0 or not os.path.isdir(db):
            return _result("codeql", "FAILED",
                           f"ساخت دیتابیس ناموفق: {(err or out)[:160]}")
        sarif = os.path.join(tmp, "res.sarif")
        rc, out, err = _run([binp, "database", "analyze", db,
                             f"codeql/{ql}-queries", "--format=sarif-latest",
                             f"--output={sarif}"], root, cancel, 900)
        if not os.path.isfile(sarif):
            return _result("codeql", "FAILED",
                           f"تحلیل ناموفق: {(err or out)[:160]}")
        return _result("codeql", "CHECKED", "", parse_sarif(_read(sarif), root))
    except TimeoutError as e:
        return _result("codeql", "CANCELLED" if (cancel is not None and cancel.is_set()) else "FAILED", str(e)[:160])
    except Exception as e:
        return _result("codeql", "FAILED", f"{type(e).__name__}: {e}"[:160])
    finally:
        import shutil as _sh
        _sh.rmtree(tmp, ignore_errors=True)

def run_external(name: str, root: str, online: bool = False, cancel=None, langs=None) -> Dict:
    """Run one external static tool on `root` (read-only) and parse it."""
    if cancel is not None and cancel.is_set():
        return _result(name, "CANCELLED", "cancelled by user")
    if name == "codeql":
        return run_codeql(root, langs, online=online, cancel=cancel)
    binpath = find_bin(name)
    if not binpath:
        return _result(name, "NOT_CHECKED", f"{name} نصب نیست")
    tmp = tempfile.mkdtemp(prefix=f"aegis-{name}-")
    try:
        if name == "ruff":
            rc, out, err = _run([binpath, "check", "--output-format", "json",
                                 "--no-cache", root], root, cancel, 180)
            if rc in (0, 1):
                return _result(name, "CHECKED", "", parse_ruff(out, root))
            return _result(name, "FAILED", (err or out)[:200])
        if name == "detect-secrets":
            rc, out, err = _run([binpath, "scan", "--all-files"], root, cancel, 240)
            if rc in (0, 1) and out.strip().startswith("{"):
                return _result(name, "CHECKED", "", parse_detect_secrets(out, root))
            return _result(name, "FAILED", (err or out)[:200])
        if name == "trufflehog":
            rc, out, err = _run([binpath, "filesystem", "--json", "--no-verification",
                                 "--no-update", root], root, cancel, 420)
            if rc in (0, 1, 183):
                return _result(name, "CHECKED", "", parse_trufflehog(out, root))
            return _result(name, "FAILED", (err or out)[:200])
        if name == "gosec":
            jf = os.path.join(tmp, "gosec.json")
            rc, out, err = _run([binpath, "-fmt=json", "-out", jf, "-quiet", "./..."],
                                root, cancel, 420)
            txt = _read(jf)
            if txt.strip().startswith("{"):
                return _result(name, "CHECKED", "", parse_gosec(txt, root))
            return _result(name, "FAILED", (err or out)[:200] or f"rc={rc}")
        if name == "brakeman":
            jf = os.path.join(tmp, "brakeman.json")
            rc, out, err = _run([binpath, "-q", "--no-pager", "-f", "json",
                                 "-o", jf, root], root, cancel, 420)
            txt = _read(jf)
            if txt.strip().startswith("{"):
                return _result(name, "CHECKED", "", parse_brakeman(txt, root))
            return _result(name, "FAILED", (err or out)[:200] or f"rc={rc}")
        if name == "bearer":
            jf = os.path.join(tmp, "bearer.json")
            rc, out, err = _run([binpath, "scan", root, "-f", "json",
                                 "--output", jf, "--hide-progress-bar"],
                                root, cancel, 420)
            txt = _read(jf)
            if txt.strip().startswith(("{", "[")):
                return _result(name, "CHECKED", "", parse_bearer(txt, root))
            return _result(name, "FAILED", (err or out)[:200] or f"rc={rc}")
        if name == "osv-scanner":
            if not online:
                return _result(name, "NOT_CHECKED",
                               "نیازمند اینترنت (--online); آفلاین اجرا نشد")
            rc, out, err = _run([binpath, "scan", "source", "-r", "--format", "json",
                                 root], root, cancel, 420)
            if out.strip().startswith("{"):
                return _result(name, "CHECKED", "", parse_osv(out, root))
            return _result(name, "FAILED", (err or out)[:200] or f"rc={rc}")
        if name == "checkov":
            rc, out, err = _run([binpath, "-d", root, "-o", "json", "--quiet",
                                 "--compact", "--skip-download"], root, cancel, 600)
            if out.strip().startswith(("{", "[")):
                return _result(name, "CHECKED", "", parse_checkov(out, root))
            return _result(name, "FAILED", (err or out)[:200] or f"rc={rc}")
        if name == "kics":
            qdir = os.path.expanduser("~/AEGIS-TOOLCHAIN/tools/kics/assets/queries")
            ldir = os.path.expanduser("~/AEGIS-TOOLCHAIN/tools/kics/assets/libraries")
            argv = [binpath, "scan", "-p", root, "--report-formats", "json",
                    "-o", tmp, "--no-progress", "-s"]
            if os.path.isdir(qdir):
                argv += ["-q", qdir]
            if os.path.isdir(ldir):
                argv += ["-b", ldir]
            rc, out, err = _run(argv, root, cancel, 420)
            txt = _read(os.path.join(tmp, "results.json"))
            if txt.strip().startswith("{"):
                return _result(name, "CHECKED", "", parse_kics(txt, root))
            return _result(name, "FAILED", (err or out)[:200] or f"rc={rc}")
        if name == "syft":
            rc, out, err = _run([binpath, "dir:" + root, "-o", "cyclonedx-json",
                                 "--quiet"], root, cancel, 240)
            try:
                comps = len((json.loads(out)).get("components") or [])
            except Exception:
                comps = 0
            if comps:
                return _result(name, "CHECKED", f"SBOM: {comps} کامپوننت شناسایی شد")
            return _result(name, "CHECKED" if out.strip() else "FAILED",
                           "SBOM خالی" if not comps else "")
    except TimeoutError as e:
        return _result(name, "CANCELLED" if (cancel is not None and cancel.is_set())
                       else "FAILED", str(e)[:200])
    except Exception as e:
        return _result(name, "FAILED", f"{type(e).__name__}: {e}"[:200])
    finally:
        import shutil as _sh
        _sh.rmtree(tmp, ignore_errors=True)
    return _result(name, "NOT_CHECKED", "ابزار پشتیبانی نشد")
