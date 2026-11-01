"""Stored task results (export, "show in my language") and per-user preferences."""

from __future__ import annotations

import time
from datetime import timedelta

from ravn.core.db import Database
from ravn.core.models import TaskResult


class ResultStore:
    def __init__(self, db: Database, retention: timedelta) -> None:
        self._db = db
        self._retention = retention

    async def save(self, result: TaskResult) -> None:
        request = result.request
        await self._db.execute(
            "INSERT OR REPLACE INTO results (id, platform, channel_id, user_id, created_at,"
            " payload) VALUES (?, ?, ?, ?, ?, ?)",
            (
                result.id,
                request.platform,
                request.context.channel_id,
                request.user_id,
                time.time(),
                result.model_dump_json(),
            ),
        )

    async def get(self, result_id: str) -> TaskResult | None:
        """A result by ID. Everyone may fetch any result (ADR-0006)."""
        row = await self._db.fetchone(
            "SELECT payload, created_at FROM results WHERE id = ?", (result_id,)
        )
        if row is None or self._expired(row["created_at"]):
            return None
        return TaskResult.model_validate_json(row["payload"])

    async def latest(
        self, *, platform: str, channel_id: str | None, user_id: str
    ) -> TaskResult | None:
        """The user's most recent result in this channel (for `export` without an ID)."""
        row = await self._db.fetchone(
            "SELECT payload, created_at FROM results WHERE platform = ? AND user_id = ?"
            " AND channel_id IS ? ORDER BY created_at DESC LIMIT 1",
            (platform, user_id, channel_id),
        )
        if row is None or self._expired(row["created_at"]):
            return None
        return TaskResult.model_validate_json(row["payload"])

    async def purge(self) -> None:
        cutoff = time.time() - self._retention.total_seconds()
        await self._db.execute("DELETE FROM results WHERE created_at < ?", (cutoff,))

    def _expired(self, created_at: float) -> bool:
        return created_at < time.time() - self._retention.total_seconds()


class PreferenceStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    async def get_locale(self, platform: str, user_id: str) -> str | None:
        row = await self._db.fetchone(
            "SELECT locale FROM user_prefs WHERE platform = ? AND user_id = ?", (platform, user_id)
        )
        return str(row["locale"]) if row else None

    async def set_locale(self, platform: str, user_id: str, locale: str | None) -> None:
        if locale is None:
            await self._db.execute(
                "DELETE FROM user_prefs WHERE platform = ? AND user_id = ?", (platform, user_id)
            )
            return
        await self._db.execute(
            "INSERT OR REPLACE INTO user_prefs (platform, user_id, locale) VALUES (?, ?, ?)",
            (platform, user_id, locale),
        )
