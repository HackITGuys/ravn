"""Stored task results, so a result can be exported by ID after the call returned."""

from __future__ import annotations

import time
from datetime import timedelta

from ravn.core.db import Database
from ravn.core.models import LookupResult


class ResultStore:
    def __init__(self, db: Database, retention: timedelta) -> None:
        self._db = db
        self._retention = retention

    async def save(self, result: LookupResult) -> None:
        await self._db.execute(
            "INSERT OR REPLACE INTO results (id, created_at, payload) VALUES (?, ?, ?)",
            (result.id, time.time(), result.model_dump_json()),
        )

    async def get(self, result_id: str) -> LookupResult | None:
        """A result by ID. Everyone with the token may fetch any result (ADR-0006)."""
        row = await self._db.fetchone(
            "SELECT payload, created_at FROM results WHERE id = ?", (result_id,)
        )
        if row is None or self._expired(row["created_at"]):
            return None
        return LookupResult.model_validate_json(row["payload"])

    async def purge(self) -> None:
        cutoff = time.time() - self._retention.total_seconds()
        await self._db.execute("DELETE FROM results WHERE created_at < ?", (cutoff,))

    def _expired(self, created_at: float) -> bool:
        return created_at < time.time() - self._retention.total_seconds()
