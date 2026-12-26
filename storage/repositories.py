"""Repositories: thin CRUD helpers over SQLite. All timestamps UTC ISO."""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from core import config
from storage.database import connect, init_db

_INITIALIZED: set = set()


def _con():
    p = str(config.db_path())
    if p not in _INITIALIZED:
        init_db(p)
        _INITIALIZED.add(p)
    return connect(p)


def _row(r) -> Optional[Dict[str, Any]]:
    return dict(r) if r is not None else None


def _rows(rs) -> List[Dict[str, Any]]:
    return [dict(r) for r in rs]


# ---------------- audit ----------------
def audit(kind: str, message: str, actor: str = "system") -> None:
    con = _con()
    try:
        con.execute("INSERT INTO audit_log(ts, actor, kind, message) "
                    "VALUES(?,?,?,?)", (config.utcnow(), actor, kind, message))
        con.commit()
    finally:
        con.close()


def audit_tail(limit: int = 100) -> List[Dict[str, Any]]:
    con = _con()
    try:
        return _rows(con.execute(
            "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)))
    finally:
        con.close()


# ---------------- runs ----------------
def start_run(kind: str, program_id: Optional[int]) -> int:
    con = _con()
    try:
        cur = con.execute(
            "INSERT INTO runs(kind, program_id, started_at) VALUES(?,?,?)",
            (kind, program_id, config.utcnow()))
        con.commit()
        return cur.lastrowid
    finally:
        con.close()


def finish_run(run_id: int, status: str, summary: str = "") -> None:
    con = _con()
    try:
        con.execute("UPDATE runs SET finished_at=?, status=?, summary=? "
                    "WHERE id=?", (config.utcnow(), status, summary, run_id))
        con.commit()
    finally:
        con.close()


# ---------------- programs ----------------
def add_program(name: str, platform: str = "", policy_url: str = "",
                rate_limit_rps: float = 1.0, report_sla_days: int = 0,
                notes: str = "", auth_expires_at: str = "") -> int:
    con = _con()
    try:
        cur = con.execute(
            "INSERT INTO programs(name, platform, policy_url, rate_limit_rps, "
            "report_sla_days, notes, auth_expires_at, created_at) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (name, platform, policy_url, rate_limit_rps, report_sla_days,
             notes, auth_expires_at, config.utcnow()))
        con.commit()
        return cur.lastrowid
    finally:
        con.close()


def list_programs() -> List[Dict[str, Any]]:
    con = _con()
    try:
        return _rows(con.execute("SELECT * FROM programs ORDER BY id"))
    finally:
        con.close()


def get_program(pid: int) -> Optional[Dict[str, Any]]:
    con = _con()
    try:
        return _row(con.execute("SELECT * FROM programs WHERE id=?", (pid,))
                    .fetchone())
    finally:
        con.close()


# ---------------- scope ----------------
def add_scope_rule(program_id: int, pattern: str, kind: str = "include",
                   note: str = "") -> int:
    con = _con()
    try:
        cur = con.execute(
            "INSERT INTO scope_rules(program_id, pattern, kind, note) "
            "VALUES(?,?,?,?)", (program_id, pattern, kind, note))
        con.commit()
        return cur.lastrowid
    finally:
        con.close()


def list_scope_rules(program_id: int) -> List[Dict[str, Any]]:
    con = _con()
    try:
        return _rows(con.execute(
            "SELECT * FROM scope_rules WHERE program_id=? ORDER BY id",
            (program_id,)))
    finally:
        con.close()


# ---------------- assets / endpoints ----------------
def add_asset(program_id: int, kind: str, value: str, source: str = "manual",
              method: str = "", notes: str = "") -> int:
    con = _con()
    try:
        con.execute(
            "INSERT OR IGNORE INTO assets(program_id, kind, value, source, "
            "method, discovered_at, notes) VALUES(?,?,?,?,?,?,?)",
            (program_id, kind, value, source, method, config.utcnow(), notes))
        con.commit()
        r = con.execute(
            "SELECT id FROM assets WHERE program_id=? AND kind=? AND value=?",
            (program_id, kind, value)).fetchone()
        return r["id"]
    finally:
        con.close()


def list_assets(program_id: int) -> List[Dict[str, Any]]:
    con = _con()
    try:
        return _rows(con.execute(
            "SELECT * FROM assets WHERE program_id=? ORDER BY id",
            (program_id,)))
    finally:
        con.close()


def add_endpoint(program_id: int, method: str, path: str,
                 params: Optional[List[str]] = None, asset_id: Optional[int] = None,
                 source: str = "manual", notes: str = "") -> int:
    con = _con()
    try:
        con.execute(
            "INSERT OR IGNORE INTO endpoints(program_id, asset_id, method, "
            "path, params, source, discovered_at, notes) VALUES(?,?,?,?,?,?,?,?)",
            (program_id, asset_id, method, path, json.dumps(params or []),
             source, config.utcnow(), notes))
        con.commit()
        r = con.execute(
            "SELECT id FROM endpoints WHERE program_id=? AND method=? AND path=?",
            (program_id, method, path)).fetchone()
        return r["id"]
    finally:
        con.close()


def list_endpoints(program_id: int) -> List[Dict[str, Any]]:
    con = _con()
    try:
        return _rows(con.execute(
            "SELECT * FROM endpoints WHERE program_id=? ORDER BY id",
            (program_id,)))
    finally:
        con.close()


# ---------------- findings ----------------
_FINDING_FIELDS = (
    "asset_id", "hypothesis_id", "title", "category", "cwe", "owasp",
    "source_tool", "source_version", "component", "location", "line",
    "severity", "priority", "confidence", "status", "evidence_refs",
    "reproduction_steps", "expected_result", "observed_result", "impact",
    "remediation", "reviewed_by_human", "duplicate_of", "limitations",
    "not_checked")


def add_finding(program_id: int, **kw) -> int:
    now = config.utcnow()
    data = {k: kw.get(k) for k in _FINDING_FIELDS}
    data.update({
        "title": kw.get("title") or "(untitled)",
        "category": kw.get("category") or "other",
        "location": kw.get("location") or "",
        "line": int(kw.get("line") or 0),
        "severity": kw.get("severity") or "MEDIUM",
        "priority": kw.get("priority") or kw.get("severity") or "MEDIUM",
        "confidence": kw.get("confidence") or "LOW",
        "status": kw.get("status") or "NEW",
        "evidence_refs": kw.get("evidence_refs") or "[]",
        "reviewed_by_human": int(kw.get("reviewed_by_human") or 0),
    })
    cols = ["program_id"] + list(_FINDING_FIELDS) + ["created_at", "updated_at"]
    vals = [program_id] + [data[k] for k in _FINDING_FIELDS] + [now, now]
    con = _con()
    try:
        cur = con.execute(
            # SQL identifiers come only from the hardcoded _FINDING_FIELDS
            # whitelist; all values are ? placeholders
            f"INSERT INTO findings({','.join(cols)}) "  # nosec B608
            f"VALUES({','.join('?' * len(cols))})", vals)
        con.commit()
        return cur.lastrowid
    finally:
        con.close()


def get_finding(fid: int) -> Optional[Dict[str, Any]]:
    con = _con()
    try:
        return _row(con.execute("SELECT * FROM findings WHERE id=?",
                                (fid,)).fetchone())
    finally:
        con.close()


def list_findings(program_id: int, status: Optional[str] = None):
    con = _con()
    try:
        if status:
            return _rows(con.execute(
                "SELECT * FROM findings WHERE program_id=? AND status=? "
                "ORDER BY id", (program_id, status)))
        return _rows(con.execute(
            "SELECT * FROM findings WHERE program_id=? ORDER BY id",
            (program_id,)))
    finally:
        con.close()


def find_duplicate(program_id: int, location: str, category: str):
    con = _con()
    try:
        return _row(con.execute(
            "SELECT * FROM findings WHERE program_id=? AND location=? "
            "AND category=? LIMIT 1",
            (program_id, location, category)).fetchone())
    finally:
        con.close()


def update_finding(fid: int, **fields) -> None:
    allowed = [k for k in fields if k in _FINDING_FIELDS]
    if not allowed:
        return
    sets = ", ".join(f"{k}=?" for k in allowed) + ", updated_at=?"
    vals = [fields[k] for k in allowed] + [config.utcnow(), fid]
    con = _con()
    try:
        # columns restricted to _FINDING_FIELDS whitelist, values via ?
        con.execute(f"UPDATE findings SET {sets} WHERE id=?", vals)  # nosec B608
        con.commit()
    finally:
        con.close()


# ---------------- hypotheses ----------------
def add_hypothesis(program_id: int, **kw) -> int:
    now = config.utcnow()
    con = _con()
    try:
        cur = con.execute(
            "INSERT INTO hypotheses(program_id, finding_id, title, category, "
            "basis, logic, preconditions, proposed_test, risk, "
            "authorization_needed, expected_result, refuting_result, status, "
            "confidence, created_by, reviewed_by_human, created_at, updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (program_id, kw.get("finding_id"),
             kw.get("title") or "(untitled)", kw.get("category") or "other",
             kw.get("basis", ""), kw.get("logic", ""),
             kw.get("preconditions", ""), kw.get("proposed_test", ""),
             kw.get("risk", ""), kw.get("authorization_needed", ""),
             kw.get("expected_result", ""), kw.get("refuting_result", ""),
             kw.get("status", "DRAFT"), kw.get("confidence", "LOW"),
             kw.get("created_by", "template"),
             int(kw.get("reviewed_by_human", 0)), now, now))
        con.commit()
        return cur.lastrowid
    finally:
        con.close()


def get_hypothesis(hid: int):
    con = _con()
    try:
        return _row(con.execute("SELECT * FROM hypotheses WHERE id=?",
                                (hid,)).fetchone())
    finally:
        con.close()


def list_hypotheses(program_id: int, status: Optional[str] = None):
    con = _con()
    try:
        if status:
            return _rows(con.execute(
                "SELECT * FROM hypotheses WHERE program_id=? AND status=? "
                "ORDER BY id", (program_id, status)))
        return _rows(con.execute(
            "SELECT * FROM hypotheses WHERE program_id=? ORDER BY id",
            (program_id,)))
    finally:
        con.close()


def update_hypothesis(hid: int, **fields) -> None:
    allowed = [k for k in fields if k in
               ("title", "status", "confidence", "reviewed_by_human",
                "proposed_test", "expected_result", "refuting_result")]
    if not allowed:
        return
    sets = ", ".join(f"{k}=?" for k in allowed) + ", updated_at=?"
    con = _con()
    try:
        # columns restricted to the fixed allowed whitelist, values via ?
        con.execute(f"UPDATE hypotheses SET {sets} WHERE id=?",  # nosec B608
                    [fields[k] for k in allowed] + [config.utcnow(), hid])
        con.commit()
    finally:
        con.close()


# ---------------- evidence / reports / knowledge ----------------
def add_evidence(program_id: int, finding_id: Optional[int], kind: str,
                 path: str = "", sha256: str = "", redacted_text: str = "",
                 tool: str = "", tool_version: str = "") -> int:
    con = _con()
    try:
        cur = con.execute(
            "INSERT INTO evidence(finding_id, program_id, kind, path, sha256, "
            "redacted_text, tool, tool_version, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (finding_id, program_id, kind, path, sha256, redacted_text,
             tool, tool_version, config.utcnow()))
        con.commit()
        return cur.lastrowid
    finally:
        con.close()


def list_evidence(finding_id: int):
    con = _con()
    try:
        return _rows(con.execute(
            "SELECT * FROM evidence WHERE finding_id=? ORDER BY id",
            (finding_id,)))
    finally:
        con.close()


def add_report(finding_id: int, fmt: str, path: str,
               approved_by_human: int = 0) -> int:
    con = _con()
    try:
        cur = con.execute(
            "INSERT INTO reports(finding_id, format, path, approved_by_human, "
            "created_at) VALUES(?,?,?,?,?)",
            (finding_id, fmt, path, int(approved_by_human), config.utcnow()))
        con.commit()
        return cur.lastrowid
    finally:
        con.close()


def list_reports(finding_id: int):
    con = _con()
    try:
        return _rows(con.execute(
            "SELECT * FROM reports WHERE finding_id=? ORDER BY id",
            (finding_id,)))
    finally:
        con.close()


def add_knowledge(title: str, body: str, tags: str = "", cwe: str = "",
                  public: int = 1, program_id: Optional[int] = None) -> int:
    con = _con()
    try:
        cur = con.execute(
            "INSERT INTO knowledge(title, body, tags, cwe, public, program_id, "
            "created_at) VALUES(?,?,?,?,?,?,?)",
            (title, body, tags, cwe, int(public), program_id, config.utcnow()))
        con.commit()
        return cur.lastrowid
    finally:
        con.close()


def search_knowledge(q: str):
    like = f"%{q}%"
    con = _con()
    try:
        return _rows(con.execute(
            "SELECT * FROM knowledge WHERE title LIKE ? OR body LIKE ? "
            "OR tags LIKE ? OR cwe LIKE ? ORDER BY id DESC",
            (like, like, like, like)))
    finally:
        con.close()


def stats(program_id: Optional[int] = None) -> Dict[str, Any]:
    con = _con()
    try:
        where = " WHERE program_id=?" if program_id else ""
        args = (program_id,) if program_id else ()
        out = {"programs": con.execute(
            "SELECT COUNT(*) c FROM programs").fetchone()["c"]}
        for table in ("findings", "hypotheses", "assets", "endpoints",
                      "evidence"):
            out[table] = con.execute(
                # table name is one of the fixed literals above
                f"SELECT COUNT(*) c FROM {table}{where}",  # nosec B608
                args).fetchone()["c"]
        if program_id:
            out["by_status"] = {r["status"]: r["c"] for r in con.execute(
                "SELECT status, COUNT(*) c FROM findings WHERE program_id=? "
                "GROUP BY status", (program_id,))}
        return out
    finally:
        con.close()


# ---------------- v2 additions (policy / cvss / submission / accounts) ----
def set_program_policy(program_id: int, *, checked: bool = False,
                       allowed_tests=None, forbidden_tests=None,
                       requires_account=None, data_restrictions=None,
                       disclosure_rules=None) -> None:
    sets, vals = [], []

    def add(col, val, cast=int):
        if val is not None:
            sets.append(f"{col}=?")
            vals.append(cast(val) if cast else val)

    add("allowed_tests", allowed_tests, None)
    add("forbidden_tests", forbidden_tests, None)
    add("requires_account", requires_account, int)
    add("data_restrictions", data_restrictions, None)
    add("disclosure_rules", disclosure_rules, None)
    if checked:
        sets.append("policy_checked_at=?")
        vals.append(config.utcnow())
    if not sets:
        return
    con = _con()
    try:
        con.execute(f"UPDATE programs SET {','.join(sets)} WHERE id=?",  # nosec B608 - fixed columns above
                    vals + [program_id])
        con.commit()
    finally:
        con.close()


def set_finding_cvss(fid: int, vector: str, score: float) -> None:
    con = _con()
    try:
        con.execute("UPDATE findings SET cvss_vector=?, cvss_score=?, "
                    "updated_at=? WHERE id=?",
                    (vector, score, config.utcnow(), fid))
        con.commit()
    finally:
        con.close()


def set_submission(fid: int, submitted_at=None, responded_at=None,
                   bounty_amount=None, currency=None,
                   time_spent_minutes=None) -> None:
    sets, vals = [], []
    for col, val in (("submitted_at", submitted_at),
                     ("responded_at", responded_at),
                     ("currency", currency)):
        if val is not None:
            sets.append(f"{col}=?")
            vals.append(val)
    for col, val in (("bounty_amount", bounty_amount),
                     ("time_spent_minutes", time_spent_minutes)):
        if val is not None:
            sets.append(f"{col}=?")
            vals.append(float(val) if col == "bounty_amount" else int(val))
    if not sets:
        return
    con = _con()
    try:
        con.execute(f"UPDATE findings SET {','.join(sets)}, updated_at=? "  # nosec B608 - fixed columns above
                    "WHERE id=?", vals + [config.utcnow(), fid])
        con.commit()
    finally:
        con.close()


def append_evidence_ref(fid: int, eid: int) -> None:
    import json as _json
    f = get_finding(fid)
    if not f:
        return
    try:
        refs = _json.loads(f["evidence_refs"] or "[]")
    except Exception:
        refs = []
    if eid not in refs:
        refs.append(eid)
    update_finding(fid, evidence_refs=_json.dumps(refs))


def add_account(program_id: int, label: str, role: str = "",
                username: str = "", notes: str = "") -> int:
    con = _con()
    try:
        cur = con.execute(
            "INSERT INTO test_accounts(program_id, label, role, username, "
            "notes, created_at) VALUES(?,?,?,?,?,?)",
            (program_id, label, role, username, notes, config.utcnow()))
        con.commit()
        return cur.lastrowid
    finally:
        con.close()


def list_accounts(program_id: int):
    con = _con()
    try:
        return _rows(con.execute(
            "SELECT * FROM test_accounts WHERE program_id=? ORDER BY id",
            (program_id,)))
    finally:
        con.close()


def list_program_evidence(program_id: int):
    con = _con()
    try:
        return _rows(con.execute(
            "SELECT * FROM evidence WHERE program_id=? ORDER BY id",
            (program_id,)))
    finally:
        con.close()


def add_schedule(kind: str, target: str, every_days: int = 7,
                 program_id=None, next_run: str = "") -> int:
    con = _con()
    try:
        cur = con.execute(
            "INSERT INTO schedules(kind, program_id, target, every_days, "
            "next_run, created_at) VALUES(?,?,?,?,?,?)",
            (kind, program_id, target, int(every_days),
             next_run or config.utcnow(), config.utcnow()))
        con.commit()
        return cur.lastrowid
    finally:
        con.close()


def list_schedules():
    con = _con()
    try:
        return _rows(con.execute("SELECT * FROM schedules ORDER BY id"))
    finally:
        con.close()


def update_schedule(sid: int, **fields) -> None:
    allowed = [k for k in fields if k in ("enabled", "last_run", "next_run")]
    if not allowed:
        return
    sets = ", ".join(f"{k}=?" for k in allowed)
    con = _con()
    try:
        con.execute(f"UPDATE schedules SET {sets} WHERE id=?",  # nosec B608 - fixed columns above
                    [fields[k] for k in allowed] + [sid])
        con.commit()
    finally:
        con.close()


def program_totals(program_id: int) -> Dict[str, Any]:
    """Bounty sums per currency + recorded time."""
    con = _con()
    try:
        bounties: Dict[str, float] = {}
        for r in con.execute(
                "SELECT currency, SUM(bounty_amount) s FROM findings "
                "WHERE program_id=? AND bounty_amount IS NOT NULL "
                "GROUP BY currency", (program_id,)):
            bounties[r["currency"] or "?"] = r["s"]
        t = con.execute(
            "SELECT SUM(time_spent_minutes) s FROM findings WHERE program_id=?",
            (program_id,)).fetchone()["s"]
        return {"bounties": bounties, "time_spent_minutes": t or 0}
    finally:
        con.close()
