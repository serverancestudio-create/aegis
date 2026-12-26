"""Web-mode runner — AUTHORIZED testing only (bug-bounty scope).

Guardrails: explicit authorization + scope match + DNS/SSRF guard +
rate limits on every external tool + read-only GET requests. Light plan:
AEGIS webcheck + httpx. Deep plan adds subfinder/dnsx/tlsx/katana/nuclei
(strictly rate-limited; disabled tools are listed with reasons).
"""
from __future__ import annotations

import json
import os
import tempfile
from urllib.parse import urlparse

from core import toolchain
from core.config import APP_VERSION
from core.models import Severity
from scanners.base import ScannerFinding, run_subprocess

_AUTHZ_TAGS = {"idor", "bola", "bfla", "authz", "access-control",
               "authorization", "privilege-escalation"}
_SEV = {"critical": Severity.CRITICAL, "high": Severity.HIGH,
        "medium": Severity.MEDIUM, "low": Severity.LOW, "info": Severity.INFO}


def _mk(tool, rule, family, sev, loc, msg, ev=""):
    return ScannerFinding(tool=tool, rule=str(rule)[:80], family=family,
                          file=str(loc)[:300], line=0, severity=sev,
                          cwe="", confidence="MEDIUM",
                          message=str(msg)[:400], evidence=str(ev)[:300])


def _is_ip(host: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def plan_web(url: str, deep: bool = False) -> list:
    host = urlparse(url).hostname or ""
    D = [
        {"tool": "aegis-webcheck", "run": True,
         "reason": "بررسی پاسخ HTTP: هدرهای امنیتی، کوکی‌ها، افشا، فینگرپرینت"},
        {"tool": "httpx", "run": True,
         "reason": "پروب تک‌آدرس JSON با محدودیت نرخ (۵ req/s)"},
        {"tool": "subfinder", "run": bool(deep and host and not _is_ip(host)),
         "reason": "کشف زیردامنهٔ غیرفعال (نیازمند --deep)"},
        {"tool": "dnsx", "run": bool(deep and host and not _is_ip(host)),
         "reason": "حل DNS زیردامنه‌ها (نیازمند --deep)"},
        {"tool": "tlsx", "run": bool(deep), "reason": "اطلاعات TLS (نیازمند --deep)"},
        {"tool": "katana", "run": bool(deep),
         "reason": "خزش محدود عمق ۲ در همان دامنه با نرخ ۵ (نیازمند --deep)"},
        {"tool": "nuclei", "run": bool(deep),
         "reason": "تمپلیت‌های ssl و misconfiguration (high/critical) روی همین URL، نرخ ۵، بدون dos/fuzz (نیازمند --deep)"},
        {"tool": "naabu", "run": False, "reason": "اسکن پورت فعال؛ نیازمند --ports"},
        {"tool": "ffuf", "run": False, "reason": "فازر مسیر؛ نیازمند wordlist"},
        {"tool": "kr", "run": False, "reason": "کشف مسیر API؛ نیازمند wordlist"},
        {"tool": "arjun", "run": False, "reason": "کشف پارامتر؛ اختیاری (فاز تست)"},
        {"tool": "xnLinkFinder", "run": False, "reason": "استخراج از JS؛ اختیاری (فاز تست)"},
        {"tool": "zaproxy", "run": False, "reason": "اسکنر DAST سنگین؛ فاز تست جدا"},
        {"tool": "restler", "run": False, "reason": "نیازمند OpenAPI spec؛ فاز تست API"},
        {"tool": "schemathesis", "run": False, "reason": "نیازمند OpenAPI spec؛ فاز تست API"},
    ]
    return D


def _results(name):
    return {"tool": name, "version": toolchain.tool_version(name),
            "state": "CHECKED", "reason": "", "findings": []}


def run_web_plan(url: str, authorized: bool = False, scopes=None,
                 deep: bool = False, cancel=None, progress=None) -> tuple:
    progress = progress or (lambda *_: None)
    from scope.destination_guard import DestinationGuard
    from scope.manager import ScopeManager, ScopeRule
    from scope.rate_limiter import RateLimiter

    if not authorized:
        raise ValueError("حالت وب فقط با تأیید صریح مجاز است (--authorized). "
                         "فقط روی دامنه‌هایی اجرا کن که اجازهٔ تست آن‌ها را داری.")
    u = urlparse(url)
    host = u.hostname or ""
    if u.scheme not in ("http", "https") or not host:
        raise ValueError("URL معتبر http/https لازم است")
    rules = []
    pats = list(scopes or [host])
    if not _is_ip(host):
        pats.append("*." + host)
    for i, p in enumerate(dict.fromkeys(pats), 1):
        rules.append(ScopeRule(i, p, "include"))
    scope = ScopeManager(rules)
    dec = scope.check_url(url)
    if not dec.allowed:
        raise ValueError(f"خارج از دامنهٔ مجاز: {dec.reason}")
    guard = DestinationGuard(scope)
    decisions = plan_web(url, deep=deep)
    per_tool = []

    # 1) AEGIS native: guarded fetch + response analysis
    progress("aegis-webcheck: در حال اجرا…")
    try:
        from recon import web_checks
        from recon.http_client import GuardedFetcher
        fetcher = GuardedFetcher(guard, RateLimiter(rate_rps=2))
        res = fetcher.fetch(url, "GET", active=True)
        if res.ok:
            fs = web_checks.analyze(res.url, res.status, res.headers, res.body,
                                    header_pairs=res.header_pairs)
            for name, ev in web_checks.fingerprint(res.headers, res.body,
                                                    header_pairs=res.header_pairs):
                fs.append(_mk("aegis-webcheck", "tech-detected", "fingerprint",
                              Severity.INFO, res.url, f"فناوری شناسایی شد: {name}", ev))
            per_tool.append({"tool": "aegis-webcheck", "version": APP_VERSION,
                             "state": "CHECKED", "reason": "", "findings": fs})
        else:
            per_tool.append({"tool": "aegis-webcheck", "version": APP_VERSION,
                             "state": "NOT_CHECKED", "reason": res.blocked,
                             "findings": []})
    except Exception as e:
        per_tool.append({"tool": "aegis-webcheck", "version": APP_VERSION,
                         "state": "FAILED",
                         "reason": f"{type(e).__name__}: {e}"[:200], "findings": []})
    progress(f"aegis-webcheck: {per_tool[-1]['state']} — "
             f"{len(per_tool[-1]['findings'])} یافته")
    if cancel is not None and cancel.is_set():
        return decisions, per_tool

    def run_bin(name, argv, timeout, parse):
        if cancel is not None and cancel.is_set():
            per_tool.append({"tool": name, "version": "", "state": "CANCELLED",
                             "reason": "cancelled by user", "findings": []})
            return
        if not toolchain.find_bin(argv[0]):
            per_tool.append({"tool": name, "version": "", "state": "NOT_CHECKED",
                             "reason": f"{argv[0]} نصب نیست", "findings": []})
            return
        progress(f"{name}: در حال اجرا…")
        r = _results(name)
        try:
            rc, out, err = run_subprocess(argv, os.getcwd(), cancel, timeout)
            r["findings"] = parse(out)
            if rc not in (0, 1) and not r["findings"]:
                r["state"] = "FAILED"
                r["reason"] = (err or out)[:200] or f"rc={rc}"
        except TimeoutError as e:
            r["state"] = "CANCELLED" if (cancel is not None and cancel.is_set()) else "FAILED"
            r["reason"] = str(e)[:200]
        except Exception as e:
            r["state"] = "FAILED"
            r["reason"] = f"{type(e).__name__}: {e}"[:200]
        per_tool.append(r)
        progress(f"{name}: {r['state']} — {len(r['findings'])} یافته")

    # 2) httpx probe (single URL, rate-limited)
    def parse_httpx(out):
        fs = []
        for ln in out.splitlines():
            try:
                d = json.loads(ln)
            except Exception:
                continue
            tech = ", ".join(d.get("tech") or []) or "-"
            fs.append(_mk("httpx", "httpx-probe", "fingerprint", Severity.INFO,
                          d.get("url") or url,
                          f"پاسخ HTTP {d.get('status_code')} · title={str(d.get('title') or '')[:60]} · tech={tech}",
                          f"webserver={d.get('webserver', '-')} content_length={d.get('content_length', '-')}"))
        return fs
    run_bin("httpx", ["httpx", "-u", url, "-json", "-silent", "-rl", "5",
                      "-duc", "-timeout", "10"], 60, parse_httpx)

    subs = [host]
    if deep and not _is_ip(host):
        def parse_subfinder(out):
            fs = []
            for ln in out.splitlines():
                try:
                    d = json.loads(ln)
                except Exception:
                    continue
                h = d.get("host")
                if h and h not in subs:
                    subs.append(h)
                fs.append(_mk("subfinder", "subdomain", "asset", Severity.INFO,
                              h or "", f"زیردامنه کشف شد: {h}",
                              f"source={d.get('source','-')}"))
            return fs
        run_bin("subfinder", ["subfinder", "-d", host, "-silent", "-json",
                              "-timeout", "20"], 90,
                parse_subfinder)

        def parse_dnsx(out):
            fs = []
            for ln in out.splitlines():
                try:
                    d = json.loads(ln)
                except Exception:
                    continue
                a = ", ".join(d.get("a") or d.get("host", "") or [])[:80] if isinstance(d.get("a"), list) else str(d.get("a") or "")
                fs.append(_mk("dnsx", "dns-resolve", "asset", Severity.INFO,
                              d.get("host", ""), f"رکورد A: {a}", ""))
            return fs
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tf:
            tf.write("\n".join(subs[:60]))
            lst = tf.name
        try:
            run_bin("dnsx", ["dnsx", "-silent", "-json", "-l", lst, "-a", "-resp"],
                    90, parse_dnsx)
        finally:
            try:
                os.unlink(lst)
            except OSError:
                pass

    if deep:
        def parse_tlsx(out):
            fs = []
            for ln in out.splitlines():
                try:
                    d = json.loads(ln)
                except Exception:
                    continue
                fs.append(_mk("tlsx", "tls-info", "crypto", Severity.LOW,
                              f"{d.get('host','')}:{d.get('port', 443)}",
                              f"TLS {d.get('tls_version','-')} cipher={d.get('cipher','-')} CN={d.get('subject_cn','-')}",
                              f"issuer={d.get('issuer_org','-')}"))
            return fs
        tlsp = u.port or (443 if u.scheme == "https" else 80)
        run_bin("tlsx", ["tlsx", "-silent", "-json", "-u",
                          f"{host}:{tlsp}"], 60, parse_tlsx)

        def parse_katana(out):
            fs = []
            for ln in out.splitlines():
                try:
                    d = json.loads(ln)
                except Exception:
                    continue
                ep = (d.get("request") or {}).get("endpoint") or ""
                if not ep:
                    continue
                st = (d.get("response") or {}).get("status_code")
                fs.append(_mk("katana", "endpoint", "api-surface", Severity.INFO,
                              ep, f"مسیر کشف شد (status={st})",
                              f"method={(d.get('request') or {}).get('method','GET')}"))
            return fs
        run_bin("katana", ["katana", "-u", url, "-jsonl", "-silent", "-rl", "5",
                            "-d", "2", "-timeout", "10", "-duc", "-fs", "rdn"],
                150, parse_katana)

        def parse_nuclei(out):
            fs = []
            for ln in out.splitlines():
                try:
                    d = json.loads(ln)
                except Exception:
                    continue
                info = d.get("info") or {}
                tags = set(info.get("tags") or [])
                fam = "access-control" if tags & _AUTHZ_TAGS else "nuclei"
                sev = _SEV.get(str(info.get("severity", "")).lower(), Severity.INFO)
                fs.append(_mk("nuclei", d.get("template-id") or "nuclei", fam, sev,
                              d.get("matched-at") or d.get("host") or url,
                              info.get("name") or "یافتهٔ تمپلیت nuclei",
                              f"tags={','.join(sorted(tags))[:120]}"))
            return fs
        tpl = os.path.expanduser("~/.local/nuclei-templates")
        targs = ["-t", tpl + "/ssl",
                 "-t", tpl + "/http/misconfiguration"]
        run_bin("nuclei", ["nuclei", "-u", url, "-jsonl", "-silent",
                           "-rl", "5", "-c", "2", "-timeout", "10",
                           "-duc", "-etags",
                           "dos,fuzz,headless,intrusive",
                           "-severity", "high,critical"] + targs,
                420, parse_nuclei)
    return decisions, per_tool
