"""Local knowledge base (public knowledge vs program-private entries)."""
from __future__ import annotations

from typing import Any, Dict, List

from storage import repositories as repo


def add(title: str, body: str, tags: str = "", cwe: str = "",
        public: bool = True, program_id=None) -> int:
    return repo.add_knowledge(title, body, tags=tags, cwe=cwe,
                              public=int(public), program_id=program_id)


def search(query: str) -> List[Dict[str, Any]]:
    return repo.search_knowledge(query)
