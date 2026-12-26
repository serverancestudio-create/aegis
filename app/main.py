"""AEGIS — authorized bug-bounty research platform (CLI entry point)."""
from __future__ import annotations

import argparse
import json
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import config  # noqa: E402
from core.config import APP_VERSION  # noqa: E402
from scope.manager import ScopeManager, ScopeRule  # noqa: E402
from scope.destination_guard import DestinationGuard  # noqa: E402
from scope.rate_limiter import RateLimiter  # noqa: E402
from security import audit_log  # noqa: E402
from storage import repositories as repo  # noqa: E402


def _pm(program_id: int) -> ScopeManager:
    rules = [ScopeRule(id=r["id"], pattern=r["pattern"], kind=r["kind"],
                       note=r.get("note") or "")
             for r in repo.list_scope_rules(program_id)]
    return ScopeManager(rules)


def _guard(program_id: int) -> DestinationGuard:
    return DestinationGuard(_pm(program_id), audit=audit_log.guard_audit)


def _need_program(pid: int):
    p = repo.get_program(pid)
    if not p:
        print(f"[!] program {pid} not found")
        raise SystemExit(2)
    return p


# ---------------- commands ----------------
def cmd_doctor(args):
    from core.orchestrator import doctor_tools
    tools = doctor_tools()
    from security import audit_log as _al
    if _al.failures():
        print(f"[!] audit log write failures this session: {_al.failures()}")
    from ai.local_adapter import LocalAI
    ai = LocalAI()
    info = {
        "aegis_version": APP_VERSION,
        "data_dir": str(config.data_dir()),
        "db": str(config.db_path()),
        "tools": tools,
        "local_ai": {"available": ai.available(),
                     "model": os.path.basename(ai.model_path)
                     if ai.model_path else None,
                     "endpoint": ai.base},
    }
    if args.json:
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0
    print(f"AEGIS v{APP_VERSION} · data: {info['data_dir']}")
    for t in tools:
        print(f"  {t['tool']:<12} {'OK' if t['available'] else 'NOT AVAILABLE'}"
              f"  {t['detail']}")
    print(f"  local-ai     {'READY' if ai.available() else 'NOT CONFIGURED'}"
          f"  model={info['local_ai']['model']} ({ai.base})")
    return 0


def cmd_program_add(args):
    pid = repo.add_program(args.name, platform=args.platform or "",
                           policy_url=args.policy or "",
                           rate_limit_rps=args.rate,
                           report_sla_days=args.sla,
                           notes=args.notes or "")
    audit_log.log("program", f"created program {pid}: {args.name}")
    print(f"[+] program created: id={pid}")
    return 0


def cmd_program_list(args):
    for p in repo.list_programs():
        print(f"#{p['id']}  {p['name']}  [{p['platform'] or '-'}]  "
              f"rate={p['rate_limit_rps']}rps")
    return 0


def cmd_scope_add(args):
    _need_program(args.program)
    kind = "exclude" if args.exclude else "include"
    repo.add_scope_rule(args.program, args.pattern, kind=kind,
                        note=args.note or "")
    audit_log.log("scope", f"program {args.program}: {kind} {args.pattern}")
    print(f"[+] scope rule added ({kind}): {args.pattern}")
    return 0


def cmd_scope_list(args):
    for r in repo.list_scope_rules(args.program):
        print(f"  [{r['kind']}] {r['pattern']}  {r['note'] or ''}")
    return 0


def cmd_scope_check(args):
    d = _pm(args.program).check_url(args.url)
    print(("ALLOWED" if d.allowed else "DENIED") + f": {d.reason}")
    return 0 if d.allowed else 1


def cmd_asset_add(args):
    _need_program(args.program)
    from recon import asset_inventory
    aid = asset_inventory.add_manual(args.program, args.kind, args.value,
                                     notes=args.notes or "")
    print(f"[+] asset #{aid} recorded")
    return 0


def cmd_asset_list(args):
    for a in repo.list_assets(args.program):
        print(f"  #{a['id']} {a['kind']:<5} {a['value']}  "
              f"(source={a['source']}, {a['discovered_at']})")
    return 0


def cmd_scan(args):
    _need_program(args.program)
    from core.orchestrator import run_source_scan
    try:
        s = run_source_scan(args.program, args.path,
                            progress=lambda t, st: print(f"    {t:<12} {st}"))
    except Exception as e:
        print(f"[!] scan failed: {type(e).__name__}: {e}")
        return 2
    print(f"[i] component={s['component']} files={s['files']} "
          f"languages={','.join(s['languages']) or '-'} "
          f"added={s['findings_added']} merged={s['findings_merged']}")
    for t in s["tools"]:
        print(f"  {t['tool']:<12} {t['state']:<12} n={t['count']} {t['reason']}")
    return 0


def cmd_recon(args):
    p = _need_program(args.program)
    if not args.active:
        print("[!] recon touches the network — re-run with --active after "
              "confirming the program policy allows it")
        return 2
    from recon.http_client import GuardedFetcher
    from recon.web_mapper import crawl
    guard = _guard(args.program)
    limiter = RateLimiter(rate_rps=float(p["rate_limit_rps"]))
    stop = threading.Event()
    fetcher = GuardedFetcher(guard, limiter, audit=audit_log.log,
                             stop_event=stop)
    summary = crawl(args.program, args.url, fetcher, active=True,
                    max_pages=args.max_pages, max_depth=args.max_depth,
                    stop_event=stop,
                    save_evidence=bool(getattr(args, "save_evidence", False)))
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if summary.get("ok") else 2


def cmd_fetch(args):
    p = _need_program(args.program)
    if not args.active:
        print("[!] fetching touches the network — re-run with --active")
        return 2
    from evidence import manager as ev
    from recon.http_client import GuardedFetcher
    from security.redaction import redact_headers, redact_text
    guard = _guard(args.program)
    limiter = RateLimiter(rate_rps=float(p["rate_limit_rps"]))
    extra = {}
    for h in (args.header or []):
        if ":" in h:
            k, v = h.split(":", 1)
            extra[k.strip()] = v.strip()
    res = GuardedFetcher(guard, limiter, audit=audit_log.log).fetch(
        args.url, "GET", active=True, extra_headers=extra or None)
    if not res.ok:
        print(f"BLOCKED/ERROR: {res.blocked}")
        return 1
    eid = ev.add_http_exchange(args.program, None, "GET", res.url, res.status,
                               res.headers, res.body[:1500], tool="aegis-fetch")
    print(f"status={res.status} final_url={res.url} truncated={res.truncated} "
          f"evidence_id={eid}")
    print("headers:", json.dumps(redact_headers(res.headers)))
    print("body preview:", redact_text(res.body[:300]))
    return 0


def cmd_findings(args):
    rows = repo.list_findings(args.program, status=args.status)
    for f in rows:
        print(f"  #{f['id']} [{f['severity']}] ({f['status']}) {f['category']}"
              f"  {f['location']}  tools={f['source_tool']}")
    if not rows:
        print("  (no findings)")
    return 0


def cmd_finding_show(args):
    f = repo.get_finding(args.id)
    if not f:
        print("[!] finding not found")
        return 2
    print(json.dumps(f, ensure_ascii=False, indent=2))
    return 0


def cmd_finding_status(args):
    from validation.engine import set_status
    extra = {}
    if getattr(args, "duplicate_of", None):
        extra["duplicate_of"] = args.duplicate_of
    ok, why = set_status(args.id, args.status, human=args.human,
                         extra=extra or None)
    if not ok:
        print(f"[!] {why}")
        return 1
    print(f"[+] finding {args.id} -> {args.status} (human={args.human})")
    return 0


def cmd_hypotheses(args):
    if args.generate_for:
        from hypothesis import engine
        n = engine.generate_for_finding(args.program, args.generate_for)
        print(f"[+] generated {n} hypothesis(es) for finding {args.generate_for}")
    for h in repo.list_hypotheses(args.program):
        print(f"  #{h['id']} ({h['status']}/{h['created_by']}) {h['title']}")
    return 0


def cmd_hypothesis_decide(args, approve: bool):
    from hypothesis import engine
    ok, why = engine.decide(args.id, approve=approve, human=args.human)
    print(("[+] " if ok else "[!] ") + (why or "decided"))
    return 0 if ok else 1


def cmd_hypothesis_show(args):
    h = repo.get_hypothesis(args.id)
    if not h:
        print("[!] hypothesis not found")
        return 2
    print(json.dumps(h, ensure_ascii=False, indent=2))
    return 0


def cmd_evidence(args):
    from evidence import manager as ev
    if args.kind == "note":
        fid = args.finding if args.finding else None
        pid = (repo.get_finding(fid)["program_id"] if fid else args.program)
        eid = ev.add_note(pid, fid, args.text or "")
        print(f"[+] evidence note #{eid} added (redacted)")
        return 0
    if args.kind == "file":
        fid = args.finding if args.finding else None
        if not fid or not args.path:
            print("[!] --finding and --path are required for file evidence")
            return 2
        f = repo.get_finding(fid)
        eid = ev.add_file(f["program_id"], fid, args.path)
        print(f"[+] evidence file #{eid} stored (hashed, redacted preview)")
        return 0
    return 2


def cmd_report(args):
    from reports.builder import write_report
    r = write_report(args.finding, fmt=args.format,
                     approved_human=bool(args.approve))
    if not r.get("ok"):
        print(f"[!] {r.get('error')}")
        return 2
    print(f"[+] report written: {r['path']} "
          f"(human-approved={r['approved_by_human']})")
    return 0


def cmd_ai_explain(args):
    from ai.researcher import explain_finding
    r = explain_finding(args.finding, root=args.root)
    if not r.get("ok"):
        print(f"[!] {r.get('error')}")
        return 2
    s = r["suggestion"]
    print(f"** {s['label']} **")
    print(s["explanation"])
    print("confidence:", s["confidence"])
    for c in s["claims"]:
        print(f"  - ({c['basis']}) {c['text']}")
    return 0


def cmd_ai_hypothesis(args):
    from ai.researcher import draft_hypothesis
    r = draft_hypothesis(args.finding)
    if not r.get("ok"):
        print(f"[!] {r.get('error')}")
        return 2
    print(f"[+] AI-drafted hypothesis #{r['hypothesis_id']} stored as DRAFT "
          "(needs human approval)")
    return 0


def cmd_knowledge_add(args):
    from knowledge import store
    kid = store.add(args.title, args.body, tags=args.tags or "",
                    cwe=args.cwe or "", public=not args.private,
                    program_id=args.program if args.private else None)
    print(f"[+] knowledge entry #{kid} added")
    return 0


def cmd_knowledge_search(args):
    from knowledge import store
    for k in store.search(args.query):
        print(f"  #{k['id']} {k['title']}  [{k['tags']}] cwe={k['cwe'] or '-'}")
    return 0


def cmd_overview(args):
    from cases.manager import program_overview
    _need_program(args.program)
    print(json.dumps(program_overview(args.program), ensure_ascii=False,
                     indent=2, default=str))
    return 0


def cmd_gui(_args):
    from ui.main_window import run_gui
    return run_gui()


def cmd_quick(args):
    """One-shot check: all static tools + optional local AI summary."""
    from core.orchestrator import run_quick_scan
    print(f"[i] quick check: {args.path}")
    try:
        pid, summary, findings = run_quick_scan(
            args.path, progress=lambda t, s: print(f"    {t:<12} {s}"))
    except Exception as e:
        print(f"[!] failed: {type(e).__name__}: {e}")
        return 2
    print(f"[i] component={summary['component']} files={summary['files']} "
          f"languages={','.join(summary['languages']) or '-'}")
    print("--- tools ---")
    for t in summary["tools"]:
        print(f"  {t['tool']:<12} {t['state']:<12} n={t['count']} {t['reason']}")
    print(f"--- findings: {len(findings)} "
          f"(merged with previous: {summary['findings_merged']}) ---")
    for f in findings:
        print(f"  #{f['id']} [{f['severity']}] {f['category']} "
              f"{f['location']} tools={f['source_tool']}")
    ai_summary = None
    if args.ai:
        from ai.researcher import summarize_scan
        print("--- AI summary (local model loads once; please wait) ---")
        r = summarize_scan(pid)
        if not r.get("ok"):
            print(f"[!] AI failed: {r.get('error')}")
            return 3
        s = r["summary"]
        ai_summary = s
        print(f"** {s['label']} — confidence: {s['overall_confidence']} **")
        print(s["summary"])
        for n in s.get("findings", []):
            print(f"  - #{n['id']} ({n['confidence']}): {n['note']}")
    if args.report:
        from reports.quick import write_quick_report
        path = write_quick_report(summary["component"], summary, findings,
                                  ai_summary, args.report)
        print(f"[+] report written: {path}")
    return 0


def cmd_finding_cvss(args):
    from validation.cvss import score, severity_from_score
    if not repo.get_finding(args.id):
        print("[!] finding not found")
        return 2
    ok, sc, err = score(args.vector)
    if not ok:
        print(f"[!] invalid vector: {err}")
        return 2
    repo.set_finding_cvss(args.id, args.vector.strip(), sc)
    sev = severity_from_score(sc)
    print(f"[+] CVSS base score: {sc} ({sev}) stored for finding {args.id} "
          "(auxiliary — program rules take precedence)")
    if args.apply_severity:
        if not args.human:
            print("[!] changing severity requires --human")
            return 1
        repo.update_finding(args.id, severity=sev, priority=sev,
                            reviewed_by_human=1)
        print(f"[+] severity set to {sev} (human decision)")
    return 0


def cmd_submission(args):
    if not repo.get_finding(args.id):
        print("[!] finding not found")
        return 2
    repo.set_submission(args.id, submitted_at=args.submitted,
                        responded_at=args.responded,
                        bounty_amount=args.bounty, currency=args.currency,
                        time_spent_minutes=args.time_spent)
    print(f"[+] submission/tracking recorded for finding {args.id}")
    return 0


def cmd_program_policy(args):
    _need_program(args.program)
    repo.set_program_policy(
        args.program, checked=args.checked,
        allowed_tests=args.allowed_tests,
        forbidden_tests=args.forbidden_tests,
        requires_account=args.requires_account,
        data_restrictions=args.data_restrictions,
        disclosure_rules=args.disclosure_rules)
    print("[+] program policy fields updated")
    return 0


def cmd_account_add(args):
    _need_program(args.program)
    aid = repo.add_account(args.program, args.label, role=args.role or "",
                           username=args.username or "", notes=args.notes or "")
    print(f"[+] test account #{aid} recorded "
          "(metadata only — passwords are NEVER stored)")
    return 0


def cmd_account_list(args):
    for a in repo.list_accounts(args.program):
        print(f"  #{a['id']} [{a['label']}] role={a['role'] or '-'} "
              f"user={a['username'] or '-'} notes={a['notes'] or '-'}")
    return 0


def cmd_webcheck(args):
    p = _need_program(args.program)
    if not args.active:
        print("[!] webcheck fetches the target — re-run with --active")
        return 2
    from urllib.parse import urlparse
    from evidence import manager as ev
    from recon import web_checks
    from recon.http_client import GuardedFetcher
    from validation.deduplication import store_scan_findings
    guard = _guard(args.program)
    limiter = RateLimiter(rate_rps=float(p["rate_limit_rps"]))
    extra = {}
    for h in (args.header or []):
        if ":" in h:
            k, v = h.split(":", 1)
            extra[k.strip()] = v.strip()
    res = GuardedFetcher(guard, limiter, audit=audit_log.log).fetch(
        args.url, "GET", active=True, extra_headers=extra or None)
    if not res.ok:
        print(f"BLOCKED/ERROR: {res.blocked}")
        return 1
    eid = ev.add_http_exchange(args.program, None, "GET", res.url, res.status,
                               res.headers, res.body[:1500],
                               tool="aegis-webcheck")
    findings = web_checks.analyze(res.url, res.status, res.headers, res.body,
                                  header_pairs=res.header_pairs)
    techs = web_checks.fingerprint(res.headers, res.body,
                                   header_pairs=res.header_pairs)
    host = urlparse(res.url).hostname or "web"
    d = store_scan_findings(args.program, host, findings,
                            tool_versions={"aegis-webcheck": APP_VERSION})
    for name, evid in techs:
        repo.add_asset(args.program, "tech", name, source="fingerprint",
                       method="header-analysis", notes=evid)
    print(f"[i] fetched {res.url} -> {res.status}; evidence #{eid}")
    print(f"[i] findings +{d['added']} (merged {d['merged']}):")
    for f in findings:
        print(f"  - [{f.severity.value}] {f.rule}: {f.message[:90]}")
    print(f"[i] tech observed: {', '.join(n for n, _ in techs) or '(none)'}")
    return 0


def cmd_correlations(args):
    from validation.correlation import correlate
    _need_program(args.program)
    ins = correlate(args.program)
    if not ins:
        print("  (no correlation insights)")
    for i in ins:
        print(f"  [{i['rule']}] {i['title']}")
        print(f"      findings={i['finding_ids']} — {i['detail']}")
    return 0


def cmd_ai_report(args):
    from ai.researcher import draft_report
    r = draft_report(args.finding, apply=bool(args.apply))
    if not r.get("ok"):
        print(f"[!] {r.get('error')}")
        return 2
    dft = r["draft"]
    print("[AI suggestion — not verified]")
    print("IMPACT:", dft["impact"])
    print("REMEDIATION:", dft["remediation"])
    print("NOTES:", dft.get("notes", ""))
    if r["applied"]:
        print("[+] written into the finding (impact/remediation; "
              "reviewed_by_human remains unchanged)")
    return 0


def cmd_db(args):
    from storage import backup as bk
    if args.db_cmd == "backup":
        print(f"[+] backup: {bk.backup(encrypt=bool(args.encrypt))}")
        return 0
    if args.db_cmd == "restore":
        bk.restore(args.path, encrypted=bool(args.encrypted))
        print("[+] database restored")
        return 0
    if args.db_cmd == "migrate":
        print(f"[+] schema version: {bk.migrate()}")
        return 0
    return 2


def cmd_schedule(args):
    from core import scheduler
    if args.sched_cmd == "add":
        ok, res = scheduler.add_schedule(args.kind, args.target,
                                         every_days=args.every_days,
                                         program_id=args.program)
        print(f"[+] schedule #{res}" if ok else f"[!] {res}")
        return 0 if ok else 1
    if args.sched_cmd == "list":
        for s in repo.list_schedules():
            print(f"  #{s['id']} {s['kind']} target={s['target']} "
                  f"every={s['every_days']}d enabled={s['enabled']} "
                  f"next={s['next_run']}")
        return 0
    if args.sched_cmd == "run":
        res = scheduler.run_due()
        print(f"[+] ran {len(res)} due schedule(s)")
        for r in res:
            print("  ", r)
        return 0
    if args.sched_cmd in ("enable", "disable"):
        repo.update_schedule(args.id,
                             enabled=1 if args.sched_cmd == "enable" else 0)
        print(f"[+] schedule {args.id} {args.sched_cmd}d")
        return 0
    return 2


def cmd_ac_compare(args):
    p = _need_program(args.program)
    if not args.active:
        print("[!] ac-compare fetches the target — re-run with --active and "
              "--confirm-own-accounts (your own test sessions only)")
        return 2
    from recon.access_control import compare
    from recon.http_client import GuardedFetcher

    def parse_headers(lst):
        out = {}
        for h in (lst or []):
            if ":" in h:
                k, v = h.split(":", 1)
                out[k.strip()] = v.strip()
        return out

    guard = _guard(args.program)
    limiter = RateLimiter(rate_rps=float(p["rate_limit_rps"]))
    fetcher = GuardedFetcher(guard, limiter, audit=audit_log.log)
    try:
        results = compare(args.program, args.base_url, args.path or [],
                          parse_headers(args.a_header),
                          parse_headers(args.b_header), fetcher,
                          active=True,
                          confirmed_own_accounts=bool(args.confirm_own_accounts),
                          max_paths=args.max_paths)
    except (PermissionError, ValueError) as e:
        print(f"[!] {e}")
        return 2
    for r in results:
        print(f"  {r.verdict:<24} {r.url}  A={r.a_status}({r.a_len}B) "
              f"B={r.b_status}({r.b_len}B)")
        if r.detail:
            print(f"      {r.detail}")
    flagged = [r for r in results if r.verdict not in ("identical", "error")]
    print(f"[i] {len(results)} path(s); {len(flagged)} difference(s) recorded "
          "as NEW findings for human review")
    return 0


def cmd_ai_ask(args):
    from ai.researcher import ask
    r = ask(" ".join(args.question))
    if not r.get("ok"):
        print(f"[!] {r.get('error')}")
        return 2
    print(f"** {r['label']} — provider: {r['provider']} **")
    print(r["answer"])
    return 0


def cmd_ai_status(_args):
    from ai.local_adapter import LocalAI
    from ai.online_adapter import online_cfg
    local = LocalAI()
    oc = online_cfg()
    local_txt = ("READY " + os.path.basename(local.model_path or "")
                 if local.available() else "not configured")
    online_ok = bool(oc["enabled"] and oc["base_url"] and oc["api_key"]
                     and oc["model"])
    print("local :", local_txt)
    print("online:", (f"ENABLED {oc['base_url']} model={oc['model']}"
                      if online_ok else
                      "disabled (configure: aegis ai online --base-url URL "
                      "--model M --api-key KEY)"))
    print("order : local -> online (fallback on error or invalid output)")
    return 0


def cmd_ai_online(args):
    from ai.online_adapter import save_online_config
    f = save_online_config(base_url=args.base_url or "",
                           model=args.model or "",
                           api_key=args.api_key or "",
                           enabled=not args.disable)
    masked = ("***" + (args.api_key or "")[-4:]) if args.api_key else "(unchanged)"
    print(f"[+] online AI config saved to {f} (chmod 600); "
          f"api_key={masked}; enabled={not args.disable}")
    return 0


def cmd_audit_zip(args):
    from core.audit_pipeline import run_audit_zip
    print(f"[i] audit-zip: {args.zip}")
    try:
        res = run_audit_zip(args.zip, args.output, use_ai=args.ai,
                            do_fix=args.fix,
                            allow_exec_tests=not args.no_exec_tests)
    except ValueError as e:
        print(f"[!] {e}")
        return 2
    except Exception as e:
        print(f"[!] audit failed: {type(e).__name__}: {e}")
        return 1
    prof, fs = res["profile"], res["findings"]
    print(f"[i] profile: {prof['files']} files · langs: "
          f"{', '.join(prof['languages']) or 'none'} · frameworks: "
          f"{', '.join(prof['frameworks']) or 'none'}")
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    print(f"[i] findings: {len(fs)}")
    for f in sorted(fs, key=lambda x: order.get(str(x.get("severity")), 9))[:20]:
        print(f"  - [{f.get('severity')}] {f.get('category')}: "
              f"{f.get('location')} — {str(f.get('title'))[:80]}")
    if res["fixes"] is not None:
        fx = res["fixes"]
        ver = [r for r in fx if r.get("status") == "fixed-verified"]
        print(f"[i] fixes: {len(ver)} verified, {len(fx) - len(ver)} manual")
        for r in fx:
            print(f"  - #{r.get('finding_id')} {r.get('status')}: "
                  f"{r.get('fixer') or '-'} — {str(r.get('notes'))[:90]}")
        if ver:
            print("[i] fixed-project.zip written (original ZIP untouched)")
    if res["ai"]:
        print("[i] AI summary included (local model)")
    print(f"[i] report pack: {res['out_dir']}/report.md"
          f" (+ report.html, findings.json, manifest.json)")
    return 0


def cmd_check(args):
    """Unified cycle: code (folder/file/zip) OR authorized URL."""
    from core.check_run import run_check
    src = args.source
    print(f"[i] check: {src}")
    try:
        res = run_check(src, args.output, use_ai=not args.no_ai,
                        deep=args.deep, online=args.online,
                        authorized=args.authorized,
                        scopes=args.scope or None,
                        level=("light" if args.light else "deep"),
                        formats=(args.formats.split(",") if args.formats
                                 else None))
    except ValueError as e:
        print(f"[!] {e}")
        return 2
    except Exception as e:
        print(f"[!] check failed: {type(e).__name__}: {e}")
        return 1
    if res.get("cancelled"):
        print("[i] cancelled")
        return 130
    print(f"[i] mode: {res['mode']} · findings: {res['findings']}")
    for t in res["per_tool"]:
        print(f"  - {t['tool']}: {t['state']} ({t['count']})")
    print(f"[i] raw report: {res['raw_report']}")
    if res.get("ai_report"):
        print(f"[i] AI report: {res['ai_report']} (ok={res['ai_ok']})")
    st = res.get("stats") or {}
    if st:
        print("[i] validation: " + ", ".join(
            f"{k}={v}" for k, v in st.get("by_validation", {}).items()))
    for k, v in (res.get("report_files") or {}).items():
        print(f"[i] extra report ({k}): {v}")
    return 0


def build_parser():
    ap = argparse.ArgumentParser(
        prog="aegis", description=f"AEGIS v{APP_VERSION} — authorized "
        "bug-bounty research platform (privacy-first, offline by default)")
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("doctor", help="tool + AI + environment status")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_doctor)

    pp = sub.add_parser("program", help="manage programs").add_subparsers(
        dest="program_cmd")
    a = pp.add_parser("add")
    a.add_argument("name")
    a.add_argument("--platform")
    a.add_argument("--policy")
    a.add_argument("--rate", type=float, default=1.0)
    a.add_argument("--sla", type=int, default=0)
    a.add_argument("--notes")
    a.set_defaults(func=cmd_program_add)
    pp.add_parser("list").set_defaults(func=cmd_program_list)
    a = pp.add_parser("policy", help="structured policy fields")
    a.add_argument("program", type=int)
    a.add_argument("--checked", action="store_true",
                   help="mark the policy as re-checked now")
    a.add_argument("--allowed-tests")
    a.add_argument("--forbidden-tests")
    a.add_argument("--requires-account",
                   action=argparse.BooleanOptionalAction, default=None)
    a.add_argument("--data-restrictions")
    a.add_argument("--disclosure-rules")
    a.set_defaults(func=cmd_program_policy)

    sp = sub.add_parser("scope", help="manage scope").add_subparsers(
        dest="scope_cmd")
    a = sp.add_parser("add")
    a.add_argument("program", type=int)
    a.add_argument("pattern")
    a.add_argument("--exclude", action="store_true")
    a.add_argument("--note")
    a.set_defaults(func=cmd_scope_add)
    a = sp.add_parser("list")
    a.add_argument("program", type=int)
    a.set_defaults(func=cmd_scope_list)
    a = sp.add_parser("check")
    a.add_argument("program", type=int)
    a.add_argument("url")
    a.set_defaults(func=cmd_scope_check)

    apath = sub.add_parser("asset", help="manage assets").add_subparsers(
        dest="asset_cmd")
    a = apath.add_parser("add")
    a.add_argument("program", type=int)
    a.add_argument("kind")
    a.add_argument("value")
    a.add_argument("--notes")
    a.set_defaults(func=cmd_asset_add)
    a = apath.add_parser("list")
    a.add_argument("program", type=int)
    a.set_defaults(func=cmd_asset_list)

    p = sub.add_parser("scan", help="static source scan (folder or zip)")
    p.add_argument("program", type=int)
    p.add_argument("path")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("recon", help="bounded guarded web crawl")
    p.add_argument("program", type=int)
    p.add_argument("url")
    p.add_argument("--active", action="store_true")
    p.add_argument("--max-pages", type=int, default=10)
    p.add_argument("--max-depth", type=int, default=2)
    p.add_argument("--save-evidence", action="store_true",
                   help="store each fetched exchange as redacted evidence")
    p.set_defaults(func=cmd_recon)

    p = sub.add_parser("fetch", help="single guarded GET")
    p.add_argument("program", type=int)
    p.add_argument("url")
    p.add_argument("--active", action="store_true")
    p.add_argument("--header", action="append", default=[],
                   help="extra request header 'K: V' (runtime only, "
                        "never stored or logged)")
    p.set_defaults(func=cmd_fetch)

    fp = sub.add_parser("findings", help="list findings")
    fp.add_argument("program", type=int)
    fp.add_argument("--status")
    fp.set_defaults(func=cmd_findings)

    findp = sub.add_parser("finding", help="finding details/status")
    fsub = findp.add_subparsers(dest="finding_cmd")
    a = fsub.add_parser("show")
    a.add_argument("id", type=int)
    a.set_defaults(func=cmd_finding_show)
    a = fsub.add_parser("status")
    a.add_argument("id", type=int)
    a.add_argument("status")
    a.add_argument("--human", action="store_true")
    a.add_argument("--duplicate-of", type=int,
                   help="when status=DUPLICATE, the original finding id")
    a.set_defaults(func=cmd_finding_status)
    a = fsub.add_parser("cvss")
    a.add_argument("id", type=int)
    a.add_argument("vector", help="CVSS v3.1 base vector, e.g. "
                   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    a.add_argument("--apply-severity", action="store_true")
    a.add_argument("--human", action="store_true")
    a.set_defaults(func=cmd_finding_cvss)

    sp2 = sub.add_parser("submission", help="track submission/bounty/time")
    sp2.add_argument("id", type=int)
    sp2.add_argument("--submitted")
    sp2.add_argument("--responded")
    sp2.add_argument("--bounty", type=float)
    sp2.add_argument("--currency")
    sp2.add_argument("--time-spent", type=int, dest="time_spent")
    sp2.set_defaults(func=cmd_submission)

    hp = sub.add_parser("hypotheses", help="hypotheses for a program")
    hp.add_argument("program", type=int)
    hp.add_argument("--generate-for", type=int)
    hp.set_defaults(func=cmd_hypotheses)

    hyp = sub.add_parser("hypothesis", help="hypothesis ops")
    hsub = hyp.add_subparsers(dest="hyp_cmd")
    a = hsub.add_parser("show")
    a.add_argument("id", type=int)
    a.set_defaults(func=cmd_hypothesis_show)
    a = hsub.add_parser("approve")
    a.add_argument("id", type=int)
    a.add_argument("--human", action="store_true")
    a.set_defaults(func=lambda args: cmd_hypothesis_decide(args, True))
    a = hsub.add_parser("reject")
    a.add_argument("id", type=int)
    a.add_argument("--human", action="store_true")
    a.set_defaults(func=lambda args: cmd_hypothesis_decide(args, False))

    ep = sub.add_parser("evidence", help="add evidence")
    ep.add_argument("kind", choices=["note", "file"])
    ep.add_argument("--finding", type=int)
    ep.add_argument("--program", type=int)
    ep.add_argument("--text")
    ep.add_argument("--path")
    ep.set_defaults(func=cmd_evidence)

    rp = sub.add_parser("report", help="build a report").add_subparsers(
        dest="report_cmd")
    a = rp.add_parser("build")
    a.add_argument("finding", type=int)
    a.add_argument("--format", default="md", choices=["md", "html", "json"])
    a.add_argument("--approve", action="store_true")
    a.set_defaults(func=cmd_report)

    aip = sub.add_parser("ai", help="local AI assistant").add_subparsers(
        dest="ai_cmd")
    a = aip.add_parser("explain")
    a.add_argument("finding", type=int)
    a.add_argument("--root")
    a.set_defaults(func=cmd_ai_explain)
    a = aip.add_parser("hypothesis")
    a.add_argument("finding", type=int)
    a.set_defaults(func=cmd_ai_hypothesis)
    a = aip.add_parser("report")
    a.add_argument("finding", type=int)
    a.add_argument("--apply", action="store_true",
                   help="write impact/remediation into the finding")
    a.set_defaults(func=cmd_ai_report)
    a = aip.add_parser("ask")
    a.add_argument("question", nargs="+")
    a.set_defaults(func=cmd_ai_ask)
    aip.add_parser("status").set_defaults(func=cmd_ai_status)
    a = aip.add_parser("online")
    a.add_argument("--base-url", help="OpenAI-compatible base URL, e.g. "
                   "https://api.example.com/v1")
    a.add_argument("--model")
    a.add_argument("--api-key")
    a.add_argument("--disable", action="store_true")
    a.set_defaults(func=cmd_ai_online)

    kp = sub.add_parser("knowledge", help="knowledge base").add_subparsers(
        dest="kb_cmd")
    a = kp.add_parser("add")
    a.add_argument("title")
    a.add_argument("body")
    a.add_argument("--tags")
    a.add_argument("--cwe")
    a.add_argument("--private", action="store_true")
    a.add_argument("--program", type=int)
    a.set_defaults(func=cmd_knowledge_add)
    a = kp.add_parser("search")
    a.add_argument("query")
    a.set_defaults(func=cmd_knowledge_search)

    p = sub.add_parser("webcheck", help="guarded response analysis: headers/"
                                        "cookies/disclosure + fingerprint")
    p.add_argument("program", type=int)
    p.add_argument("url")
    p.add_argument("--active", action="store_true")
    p.add_argument("--header", action="append", default=[],
                   help="extra request header 'K: V' (runtime only)")
    p.set_defaults(func=cmd_webcheck)

    p = sub.add_parser("correlations", help="cross-finding insights")
    p.add_argument("program", type=int)
    p.set_defaults(func=cmd_correlations)

    ap2 = sub.add_parser("account", help="test-account metadata (no passwords)")
    asub = ap2.add_subparsers(dest="account_cmd")
    a = asub.add_parser("add")
    a.add_argument("program", type=int)
    a.add_argument("--label", required=True)
    a.add_argument("--role")
    a.add_argument("--username")
    a.add_argument("--notes")
    a.set_defaults(func=cmd_account_add)
    a = asub.add_parser("list")
    a.add_argument("program", type=int)
    a.set_defaults(func=cmd_account_list)

    dbp = sub.add_parser("db", help="backup/restore/migrate")
    dsub = dbp.add_subparsers(dest="db_cmd")
    a = dsub.add_parser("backup")
    a.add_argument("--encrypt", action="store_true")
    a.set_defaults(func=cmd_db)
    a = dsub.add_parser("restore")
    a.add_argument("path")
    a.add_argument("--encrypted", action="store_true")
    a.set_defaults(func=cmd_db)
    dsub.add_parser("migrate").set_defaults(func=cmd_db)

    schp = sub.add_parser("schedule", help="recurring STATIC jobs only")
    ssub = schp.add_subparsers(dest="sched_cmd")
    a = ssub.add_parser("add")
    a.add_argument("--kind", default="quick_scan")
    a.add_argument("--target", required=True)
    a.add_argument("--every-days", type=int, default=7, dest="every_days")
    a.add_argument("--program", type=int)
    a.set_defaults(func=cmd_schedule)
    ssub.add_parser("list").set_defaults(func=cmd_schedule)
    ssub.add_parser("run").set_defaults(func=cmd_schedule)
    for name in ("enable", "disable"):
        a = ssub.add_parser(name)
        a.add_argument("id", type=int)
        a.set_defaults(func=cmd_schedule)

    p = sub.add_parser("ac-compare", help="compare one endpoint with two of "
                                          "your OWN test sessions (IDOR helper)")
    p.add_argument("program", type=int)
    p.add_argument("base_url")
    p.add_argument("--path", action="append", default=[], required=True)
    p.add_argument("--a-header", action="append", default=[])
    p.add_argument("--b-header", action="append", default=[])
    p.add_argument("--active", action="store_true")
    p.add_argument("--confirm-own-accounts", action="store_true",
                   help="confirm both sessions belong to YOU (test accounts)")
    p.add_argument("--max-paths", type=int, default=20)
    p.set_defaults(func=cmd_ac_compare)

    p = sub.add_parser("overview", help="program case overview")
    p.add_argument("program", type=int)
    p.set_defaults(func=cmd_overview)

    p = sub.add_parser("quick", help="one-page check: file/folder/zip, "
                                     "all static tools + optional AI summary")
    p.add_argument("path")
    p.add_argument("--ai", action="store_true",
                   help="add the local AI summary (loads the model once)")
    p.add_argument("--report", choices=["md", "html"],
                   help="also write a quick report file")
    p.set_defaults(func=cmd_quick)

    p = sub.add_parser("audit-zip", help="full audit pipeline for a project "
                       "ZIP: profile + all static tools + taint paths + "
                       "optional AI + optional sandbox-verified fixes + "
                       "report pack")
    p.add_argument("zip")
    p.add_argument("-o", "--output", default="aegis-audit-out",
                   help="output directory for the report pack")
    p.add_argument("--ai", action="store_true",
                   help="add the local AI summary (loads the model once)")
    p.add_argument("--fix", action="store_true",
                   help="attempt deterministic fixes on a COPY; export "
                        "fixed-project.zip only for verified fixes")
    p.add_argument("--no-exec-tests", action="store_true",
                   help="never run project tests during fix verification")
    p.set_defaults(func=cmd_audit_zip)

    p = sub.add_parser("check", help="unified cycle: code (folder/file/zip) "
                       "or authorized URL -> router picks tools -> raw report "
                       "+ structured AI report")
    p.add_argument("source")
    p.add_argument("-o", "--output", default="aegis-check-out")
    p.add_argument("--deep", action="store_true",
                   help="web: subfinder/dnsx/tlsx/katana/nuclei (rate-limited)")
    p.add_argument("--online", action="store_true",
                   help="allow online lookups (osv-scanner)")
    p.add_argument("--authorized", action="store_true",
                   help="confirm you are authorized to test this URL")
    p.add_argument("--scope", action="append",
                   help="allowed scope pattern(s); default = target host")
    p.add_argument("--no-ai", action="store_true",
                   help="skip the AI structured report")
    p.add_argument("--light", action="store_true",
                   help="light scan level: fastest essential checks only")
    p.add_argument("--formats", default="",
                   help="extra report formats: json,md,html,csv,sarif")
    p.set_defaults(func=cmd_check)

    sub.add_parser("gui", help="launch the Persian GUI").set_defaults(
        func=cmd_gui)
    return ap


def main(argv=None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        ap.print_help()
        return 0
    return args.func(args) or 0


if __name__ == "__main__":
    raise SystemExit(main())