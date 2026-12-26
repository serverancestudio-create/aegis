"""AI provider contract — swappable local backends."""
from __future__ import annotations

import abc
from typing import List, Dict


class AIProvider(abc.ABC):
    name: str = "provider"

    @abc.abstractmethod
    def available(self) -> bool:
        """Is the backend usable right now?"""

    @abc.abstractmethod
    def complete(self, messages: List[Dict[str, str]],
                 max_tokens: int = 480) -> str:
        """Return the raw model text for a chat-style message list."""
