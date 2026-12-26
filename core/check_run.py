"""Unified check cycle behind the GUI and `aegis check` (Phase 2).

Input: folder / file / ZIP (code mode) OR http(s) URL (authorized web mode).
The router decides WHICH tools apply and records every decision with reason.

Writes exactly two report files into out_dir:
  raw-tools-report.md      raw per-tool findings + router decisions (NO AI)
  ai-structured-report.md  structured Persian AI report: overview + grouped
                           descriptions covering ALL findings; the AI only
                           describes (never suggests fixes/solutions)
"""
from __future__ import annotations

import os
import shutil
import tempfile

from core import config
from core.config import APP_VERSION
from scanners import default_scanners
from scanners.versions import version_map
from security.redaction import redact_text
from security.safezip import UnsafeZipError, extract_safely

RAW_NAME = "raw-tools-report.md"
AI_NAME = "ai-structured-report.md"
_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_AI_CHUNK = 8
_AI_MAX_CHUNKS = 8


def _prepare_root(source: str):
    """Returns (root_dir, cleanup_dir_or_None)."""
    source = os.path.abspath(source)
    if os.path.isdir(source):
        return source, None
    if source.lower().endswith(".zip"):
        tmp = tempfile.mkdtemp(prefix="aegis-check-zip-")
        try:
            extract_safely(source, tmp)
        except UnsafeZipError:
            shutil.rmtree(tmp, ignore_errors=True)
            raise
        return tmp, tmp
    if os.path.isfile(source):
        tmp = tempfile.mkdtemp(prefix="aegis-check-file-")
        shutil.copy2(source, os.path.join(tmp, os.path.basename(source)))
        return tmp, tmp
    raise ValueError(f"مسیر پیدا نشد: {source}")


def _collect(root: str, cancel, progress) -> list:
    progress = progress or (lambda *_: None)
    versions = version_map()
    per_tool = []
    for sc in default_scanners():
        if sc.name == "osv-scanner":
            # router owns osv-scanner (online-gated) — avoid a duplicate row
            continue
        base = {"tool": sc.name, "version": versions.get(sc.name, ""),
                "reason": "", "findings": []}
        if cancel is not None and cancel.is_set():
            per_tool.append({**base, "state": "CANCELLED",
                             "reason": "cancelled by user"})
            continue
        ok, why = sc.availability()
        if not ok:
            per_tool.append({**base, "state": "NOT_CHECKED", "reason": why})
            progress(f"{sc.name}: بررسی نشد — {why}")
            continue
        progress(f"{sc.name}: در حال اجرا…")
        res = sc.run(root, cancel)
        state = res.status
        if cancel is not None and cancel.is_set() and state == "FAILED":
            state = "CANCELLED"
        per_tool.append({**base, "state": state,
                         "reason": res.reason, "findings": res.findings})
        progress(f"{sc.name}: {state} — {len(res.findings)} یافته")
    if cancel is not None and cancel.is_set():
        per_tool.append({"tool": "aegis-taint", "version": "1.0",
                         "state": "CANCELLED", "reason": "cancelled by user",
                         "findings": []})
    else:
        progress("aegis-taint: در حال اجرا…")
        try:
            from analysis import taint
            tf = taint.scan_root(root)
            per_tool.append({"tool": "aegis-taint", "version": "1.0",
                             "state": "CHECKED", "reason": "",
                             "findings": tf})
            progress(f"aegis-taint: CHECKED — {len(tf)} یافته")
        except Exception as e:
            per_tool.append({"tool": "aegis-taint", "version": "1.0",
                             "state": "FAILED",
                             "reason": f"{type(e).__name__}: {e}",
                             "findings": []})
            progress(f"aegis-taint: خطا — {e}")
    return per_tool


def _collect_entries(per_tool: list) -> list:
    entries = []
    for t in per_tool:
        for f in t["findings"]:
            entries.append({
                "tool": t["tool"], "rule": f.rule, "family": f.family,
                "severity": getattr(f.severity, "value", str(f.severity)),
                "file": f.file, "line": f.line, "cwe": f.cwe,
                "confidence": f.confidence, "message": f.message,
                "evidence": f.evidence,
            })
    entries.sort(key=lambda e: (_SEV_ORDER.get(e["severity"], 9),
                                e["file"], e["line"], e["tool"], e["rule"]))
    for i, e in enumerate(entries, 1):
        e["id"] = i
    return entries


def _entry_line(e: dict) -> str:
    ev = redact_text(str(e.get("evidence") or "")).replace("\n", " ")[:200]
    return (f"- id={e['id']} [{e['severity']}] {e['family']} "
            f"{e['file']}:{e['line']} (cwe={e['cwe'] or '-'}) "
            f"tools={e['tool']} rule={e['rule']} :: {ev}")


def build_raw_markdown(source: str, per_tool: list, entries: list,
                       plan=None, mode: str = "code") -> str:
    L = [f"# گزارش خام ابزارها — AEGIS v{APP_VERSION}", "",
         f"- منبع بررسی: `{source}`", f"- زمان: {config.utcnow()}",
         "- خروجی خام ابزارها؛ بدون هیچ دخالت هوش مصنوعی."]
    if mode == "web":
        L.append("- حالت وب (با مجوز صریح): فقط درخواست‌های HTTP به دامنهٔ "
                 "مجاز با محدودیت نرخ؛ هیچ حملهٔ مخربی انجام نشد.")
    else:
        L.append("- کد بررسی‌شده اجرا نشد و به اینترنت ارسال نشد.")
    if plan:
        L += ["", "## تشخیص و انتخاب ابزار (روتر)", "",
              "| ابزار | اجرا؟ | دلیل تصمیم |", "|---|---|---|"]
        for d in plan:
            L.append(f"| {d['tool']} | {'بله' if d.get('run') else 'خیر'} | "
                     f"{str(d.get('reason') or '').replace('|', '/')[:110]} |")
    L += ["", "## وضعیت ابزارها", "",
          "| ابزار | نسخه | وضعیت | تعداد یافته | توضیح |",
          "|---|---|---|---|---|"]
    for t in per_tool:
        L.append(f"| {t['tool']} | {t.get('version') or '-'} | {t['state']} | "
                 f"{len(t['findings'])} | "
                 f"{redact_text(str(t.get('reason') or '')).replace('|', '/')[:80]} |")
    L += ["", f"## یافته‌های خام به تفکیک ابزار ({len(entries)})", ""]
    if not entries:
        L.append("هیچ یافته‌ای توسط ابزارهای اجراشده تولید نشد.")
    by_tool: dict = {}
    for e in entries:
        by_tool.setdefault(e["tool"], []).append(e)
    for t in per_tool:
        es = by_tool.get(t["tool"], [])
        if not es:
            continue
        L += [f"### {t['tool']} ({len(es)})", ""]
        for e in es:
            L.append(f"- **#{e['id']}** `{e['rule']}` · {e['severity']} · "
                     f"`{e['file']}:{e['line']}` · {e['cwe'] or '-'}")
            L.append(f"  - {redact_text(str(e['message']))[:300]}")
            if e.get("evidence"):
                L.append(f"  - evidence: `{redact_text(str(e['evidence']))[:300]}`")
        L.append("")
    return "\n".join(L)


def _ask_overview(context: str):
    from ai import researcher as R
    from ai import output_validator as V
    prompt = R._template("report_overview_fa.txt").replace("{context}", context)
    return R._ask(prompt, 500, V.validate_overview)


def _ask_group(context: str, ids):
    from ai import researcher as R
    from ai import output_validator as V
    prompt = R._template("report_group_fa.txt").replace("{context}", context)
    return R._ask(prompt, 600, V.validate_group(ids))


def _ai_sections(entries: list, progress=None):
    """Two-stage AI writing: overview + per-chunk group descriptions.
    Returns (ok, data_or_error, provider, error)."""
    progress = progress or (lambda *_: None)
    ov_lines = [_entry_line(e) for e in entries[:16]]
    ov_ctx = "SCAN: static analysis\n" + ("\n".join(ov_lines)
                                          if ov_lines else "(no findings)")
    if len(entries) > 16:
        ov_ctx += f"\n... (total {len(entries)} findings)"
    ok, ov, prov = _ask_overview(ov_ctx)
    if not ok:
        return False, str(ov), "none", str(ov)
    groups = []
    capped = entries[:_AI_CHUNK * _AI_MAX_CHUNKS]
    chunks = ([capped[i:i + _AI_CHUNK]
               for i in range(0, len(capped), _AI_CHUNK)] if capped else [])
    for idx, ch in enumerate(chunks, 1):
        ids = [e["id"] for e in ch]
        progress(f"هوش مصنوعی: توصیف گروه {idx}/{len(chunks)}…")
        gctx = "GROUP FINDINGS:\n" + "\n".join(_entry_line(e) for e in ch)
        ok2, g, _p2 = _ask_group(gctx, ids)
        if ok2:
            groups.append({"title": g["title"],
                           "description": g["description"],
                           "finding_ids": g.get("finding_ids") or ids,
                           "chunk_ids": ids,
                           "confidence": g.get("confidence", "low")})
    return True, {"overview": ov["overview"],
                  "overall_confidence": ov.get("overall_confidence", "low"),
                  "groups": groups, "online": bool(ov.get("online"))}, prov, ""


def _table_row(e: dict) -> str:
    msg = redact_text(str(e.get('message', ''))).replace('|', '/')[:200]
    return (f"| #{e.get('id')} | {e.get('severity')} | {e.get('tool')} | "
            f"`{e.get('rule')}` | `{e.get('file')}:{e.get('line')}` | "
            f"{msg} |")




def _clean_narrative(text: str) -> str:
    """Deterministic guard for small models: drop repeated sentences."""
    import re as _re
    t = str(text or "").strip()
    if not t:
        return ""
    parts = _re.split(r"(?<=[.!?؟])\s+", t)
    seen, out = set(), []
    for p in parts:
        key = _re.sub(r"\s+", " ", p.strip())
        if not key or key in seen:
            continue
        seen.add(key)
        out.append(key)
    return " ".join(out)[:1800]


def build_ai_markdown(source: str, entries: list, data: dict,
                      provider: str) -> str:
    from ai.output_validator import AI_LABEL
    by_id = {e["id"]: e for e in entries}
    covered = set()
    L = [f"# گزارش ساختاریافته هوش مصنوعی — AEGIS v{APP_VERSION}", "",
         f"- منبع بررسی: `{source}`", f"- زمان: {config.utcnow()}",
         f"- مدل/ارائه‌دهنده: {provider}",
         f"- اعتماد کلی: {data.get('overall_confidence', 'low')}",
         "- نقش هوش مصنوعی: فقط توصیف یافته‌ها؛ هیچ راه‌حل یا توصیهٔ اصلاحی "
         "ارائه نمی‌شود.", ""]
    if data.get("online"):
        L += ["> هشدار: پاسخ از ارائه‌دهندهٔ آنلاین دریافت شد (fallback).", ""]
    L += ["## نمای کلی", "", _clean_narrative(data.get("overview", "")), ""]
    L += ["## بخش‌ها", ""]
    groups = data.get("groups") or []
    if not groups and entries:
        L += ["(هیچ توصیف گروهی از مدل دریافت نشد؛ فهرست کامل یافته‌ها "
              "در پایین آمده است.)", ""]
    for i, g in enumerate(groups, 1):
        gids = [j for j in dict.fromkeys(
            list(g.get("chunk_ids") or []) + list(g.get("finding_ids") or []))
            if j in by_id]
        gids.sort()
        covered.update(gids)
        L += [f"### {i}. {g.get('title', '')} "
              f"(اعتماد: {g.get('confidence', 'low')})", "",
              _clean_narrative(g.get("description", "")), ""]
        if gids:
            L += ["| شناسه | شدت | ابزار | قاعده | مکان | پیام |",
                  "|---|---|---|---|---|---|"]
            for j in gids:
                L.append(_table_row(by_id[j]))
            L.append("")
    rest = [e for e in entries if e["id"] not in covered]
    if rest:
        L += ["## یافته‌های بدون شرح هوش مصنوعی", "",
              "| شناسه | شدت | ابزار | قاعده | مکان | پیام |",
              "|---|---|---|---|---|---|"]
        for e in rest:
            L.append(_table_row(e))
        L.append("")
    counts: dict = {}
    for e in entries:
        k = str(e.get("severity") or "?")
        counts[k] = counts.get(k, 0) + 1
    L += ["## پوشش و آمار", "",
          f"- مجموع یافته‌ها: **{len(entries)}** — در بخش‌های هوش مصنوعی: "
          f"**{len(covered)}** از {len(entries)}",
          "- توزیع شدت: " + (", ".join(f"{k}: {v}" for k, v in
                                      sorted(counts.items())) or "بدون یافته"),
          "- شناسه‌های پوشش‌داده‌شده: " + (", ".join(f"#{i}" for i in
                                                 sorted(covered)) or "—"),
          ""]
    if entries and len(covered) == len(entries):
        L.append("- نتیجهٔ پوشش: **۱۰۰٪ یافته‌ها در گزارش آمده‌اند.**")
    elif entries:
        L.append(f"- نتیجهٔ پوشش: {len(entries) - len(covered)} یافته بدون شرح "
                 "AI در جدول بخش پایانی آمده است.")
    L += ["", "## برچسب", "", f"> {AI_LABEL}", ""]
    return "\n".join(L)


def build_ai_failure_markdown(source: str, error: str) -> str:
    return "\n".join([
        f"# گزارش ساختاریافته هوش مصنوعی — AEGIS v{APP_VERSION}", "",
        f"- منبع بررسی: `{source}`", f"- زمان: {config.utcnow()}",
        "- وضعیت: **تولید گزارش هوش مصنوعی ناموفق بود**", "",
        f"- علت: `{error}`", "",
        "برای تولید این گزارش، مدل محلی (llama-server) باید در دسترس باشد "
        "(یا ارائه‌دهندهٔ آنلاین تنظیم شود). "
        "گزارش خام ابزارها مستقل از هوش مصنوعی و کامل تولید شده است.", ""])


def run_check(source: str, out_dir: str, progress=None, cancel=None,
              use_ai: bool = True, deep: bool = False, online: bool = False,
              authorized: bool = False, scopes=None, level: str = "deep",
              formats=None) -> dict:
    """Full cycle: classify -> router plan -> run -> reports.

    Default writes exactly the two classic reports (raw + AI).
    `formats=["json","md","html","csv","sarif"]` additionally writes the
    professional report pack via core.report_engine.
    """
    progress = progress or (lambda *_: None)
    started = config.utcnow()
    root_model = None
    from core.router import classify_source, run_code_plan
    cls = classify_source(source)
    if not out_dir:
        raise ValueError("پوشه خروجی انتخاب نشده است")
    out_dir = os.path.abspath(out_dir)
    os.makedirs(out_dir, exist_ok=True)
    mode = cls["mode"]
    decisions, per_tool = [], []
    cleanup = None
    try:
        if mode == "web":
            from core import web_runner
            progress("حالت وب: بررسی مجوز و دامنه…")
            decisions, per_tool = web_runner.run_web_plan(
                source, authorized=authorized, scopes=scopes, deep=deep,
                cancel=cancel, progress=progress)
            source_display = source
        else:
            source_display = cls["source"]
            root, cleanup = _prepare_root(source_display)
            root_model = root
            progress("شروع بررسی با ابزارهای ایستای AEGIS…")
            per_tool = _collect(root, cancel, progress)
            if cancel is not None and cancel.is_set():
                progress("بررسی متوقف شد؛ گزارشی نوشته نشد.")
                return {"cancelled": True}
            from analysis import profiler as _prof
            prof = _prof.profile(root)
            progress("روتر: انتخاب ابزارهای اضافی بر اساس نوع پروژه…")
            decisions, ext = run_code_plan(root, prof, online=online,
                                           cancel=cancel, progress=progress,
                                           level=level)
            per_tool += ext
        if cancel is not None and cancel.is_set():
            progress("بررسی متوقف شد؛ گزارشی نوشته نشد.")
            return {"cancelled": True}
        entries = _collect_entries(per_tool)
        from core import finding_model as _fm
        model = _fm.build_model(entries, per_tool, source_display, mode,
                                root=(root_model if mode == "code" else None))
        raw_path = os.path.join(out_dir, RAW_NAME)
        with open(raw_path, "w", encoding="utf-8") as fh:
            fh.write(build_raw_markdown(source_display, per_tool, entries,
                                        plan=decisions, mode=mode))
        _chmod600(raw_path)
        progress(f"گزارش خام نوشته شد ({len(entries)} یافته): {raw_path}")
        ai_path, ai_ok, error = None, False, ""
        if use_ai:
            progress("هوش مصنوعی: نوشتن نمای کلی و بخش‌ها…")
            try:
                ok, data, prov, err = _ai_sections(entries, progress)
            except Exception as e:
                ok = False
                data = f"{type(e).__name__}: {e}"
                prov = "none"
            ai_path = os.path.join(out_dir, AI_NAME)
            if ok:
                text = build_ai_markdown(source_display, entries, data, prov)
                ai_ok = True
                progress(f"گزارش هوش مصنوعی نوشته شد: {ai_path}")
            else:
                error = str(data)[:300]
                text = build_ai_failure_markdown(source_display, error)
                progress(f"گزارش هوش مصنوعی تولید نشد — {error}")
            with open(ai_path, "w", encoding="utf-8") as fh:
                fh.write(text)
            _chmod600(ai_path)
        summary = [{"tool": t["tool"], "state": t["state"],
                    "version": t.get("version", ""),
                    "count": len(t["findings"])} for t in per_tool]
        report_paths = {}
        if formats:
            try:
                from core import report_engine as _re
                lvl = ("deep" if deep else "light") if mode == "web" else level
                report_paths = _re.write_reports(
                    out_dir, model, source=source_display, mode=mode,
                    started=started, finished=config.utcnow(),
                    plan=decisions, level=lvl, formats=formats)
                progress("بستهٔ گزارش حرفه‌ای نوشته شد: " +
                         ", ".join(sorted(report_paths)))
            except Exception as e:
                progress(f"خطا در تولید گزارش اضافه: {type(e).__name__}: {e}")
        return {"cancelled": False, "mode": mode, "raw_report": raw_path,
                "ai_report": ai_path, "ai_ok": ai_ok, "error": error,
                "findings": len(entries), "per_tool": summary,
                "plan": decisions, "stats": model["stats"],
                "dup_groups": model["dup_groups"],
                "correlations": model["correlations"],
                "report_files": report_paths}
    finally:
        if cleanup:
            shutil.rmtree(cleanup, ignore_errors=True)


def _chmod600(path: str) -> None:
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
