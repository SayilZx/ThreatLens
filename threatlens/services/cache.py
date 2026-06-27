from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any


@dataclass
class CacheEntry:
    value: Any
    expires_at: float


class TTLCache:
    """Small in-memory TTL cache for API responses.

    This keeps the app dependency-light while protecting rate-limited public
    APIs such as NVD from repeated refreshes during dashboard use.
    """

    def __init__(self, default_ttl: int = 3600) -> None:
        self.default_ttl = default_ttl
        self._store: dict[str, CacheEntry] = {}

    def get(self, key: str) -> Any | None:
        entry = self._store.get(key)
        if not entry:
            return None
        if entry.expires_at < time.time():
            self._store.pop(key, None)
            return None
        return entry.value

    def set(self, key: str, value: Any, ttl: int | None = None) -> None:
        lifetime = ttl if ttl is not None else self.default_ttl
        self._store[key] = CacheEntry(value=value, expires_at=time.time() + lifetime)

    def clear(self) -> None:
        self._store.clear()

