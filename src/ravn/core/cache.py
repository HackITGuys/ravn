"""TTL cache of provider findings (FR-ENG-08). Keys never include the user."""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Mapping
from datetime import timedelta
from typing import Any

from ravn.core.db import Database
from ravn.core.models import Finding, IoC


class Cache:
    def __init__(self, db: Database) -> None:
        self._db = db
        self.hits = 0
        self.misses = 0

    @staticmethod
    def key(provider: str, ioc: IoC, params: Mapping[str, Any]) -> str:
        material = json.dumps([provider, ioc.type, ioc.value, params], sort_keys=True, default=str)
        return hashlib.sha256(material.encode()).hexdigest()

    async def get(self, key: str) -> Finding | None:
        row = await self._db.fetchone("SELECT value, expires_at FROM cache WHERE key = ?", (key,))
        if row is None or row["expires_at"] < time.time():
            self.misses += 1
            return None
        self.hits += 1
        return Finding.model_validate_json(row["value"])

    async def set(self, key: str, finding: Finding, ttl: timedelta) -> None:
        if ttl.total_seconds() <= 0:
            return
        await self._db.execute(
            "INSERT OR REPLACE INTO cache (key, value, expires_at) VALUES (?, ?, ?)",
            (key, finding.model_dump_json(), time.time() + ttl.total_seconds()),
        )

    async def purge_expired(self) -> None:
        await self._db.execute("DELETE FROM cache WHERE expires_at < ?", (time.time(),))

    @property
    def hit_rate(self) -> float | None:
        total = self.hits + self.misses
        return self.hits / total if total else None
