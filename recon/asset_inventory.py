"""Asset inventory helpers (manual entries always carry source+time)."""
from __future__ import annotations

from typing import List

from storage import repositories as repo


def add_manual(program_id: int, kind: str, value: str, notes: str = "") -> int:
    return repo.add_asset(program_id, kind, value, source="manual",
                          notes=notes)


def summary(program_id: int) -> dict:
    assets = repo.list_assets(program_id)
    by_kind: dict = {}
    for a in assets:
        by_kind[a["kind"]] = by_kind.get(a["kind"], 0) + 1
    return {"total": len(assets), "by_kind": by_kind,
            "endpoints": len(repo.list_endpoints(program_id))}


def hosts_in_scope(program_id: int, scope_manager) -> List[str]:
    out = []
    for a in repo.list_assets(program_id):
        if a["kind"] == "host" and \
                scope_manager.check_url(f"https://{a['value']}/").allowed:
            out.append(a["value"])
    return out
