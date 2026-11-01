"""Local intel store: indicators and STIX objects from feeds and imports (ADR-0004)."""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from ravn.core.db import Database
from ravn.core.models import IoC, IoCType, Verdict
from ravn.intel.tlp import TLP


@dataclass(frozen=True)
class StoredIndicator:
    feed: str
    ioc_type: IoCType
    value: str
    """Normalised exactly like `ravn.core.ioc.normalise` so lookups match."""
    tlp: TLP
    verdict: Verdict
    label: str
    """Short description from the source (untrusted)."""
    source_ref: str | None = None
    valid_until: datetime | None = None


@dataclass(frozen=True)
class StoredObject:
    feed: str
    id: str
    type: str
    external_id: str | None
    name: str | None
    tlp: TLP
    payload: dict[str, Any]


@dataclass(frozen=True)
class FeedState:
    name: str
    last_sync: float | None
    cursor: str | None
    object_count: int
    last_error: str | None


class IntelStore:
    def __init__(self, db: Database) -> None:
        self._db = db

    # --- indicators

    async def upsert_indicators(self, indicators: Iterable[StoredIndicator]) -> int:
        now = time.time()
        rows = [
            (
                i.feed,
                i.ioc_type.value,
                i.value,
                i.tlp.value,
                i.verdict.value,
                i.label[:500],
                i.source_ref,
                i.valid_until.timestamp() if i.valid_until else None,
                now,
            )
            for i in indicators
        ]
        if rows:
            await self._db.executemany(
                "INSERT INTO intel_indicators (feed, ioc_type, value, tlp, verdict, label,"
                " source_ref, valid_until, first_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
                " ON CONFLICT (feed, ioc_type, value) DO UPDATE SET tlp = excluded.tlp,"
                " verdict = excluded.verdict, label = excluded.label,"
                " source_ref = excluded.source_ref, valid_until = excluded.valid_until",
                rows,
            )
        return len(rows)

    async def lookup(self, ioc: IoC) -> list[StoredIndicator]:
        rows = await self._db.fetchall(
            "SELECT * FROM intel_indicators WHERE ioc_type = ? AND value = ?"
            " AND (valid_until IS NULL OR valid_until > ?) ORDER BY feed",
            (ioc.type.value, ioc.value, time.time()),
        )
        return [_indicator(row) for row in rows]

    async def expire(self, feed: str, max_age: timedelta) -> None:
        now = time.time()
        await self._db.execute(
            "DELETE FROM intel_indicators WHERE feed = ? AND (first_seen < ? OR valid_until < ?)",
            (feed, now - max_age.total_seconds(), now),
        )

    async def count_indicators(self, feed: str) -> int:
        row = await self._db.fetchone(
            "SELECT COUNT(*) AS n FROM intel_indicators WHERE feed = ?", (feed,)
        )
        return int(row["n"]) if row else 0

    # --- objects (e.g. the ATT&CK knowledge base)

    async def replace_objects(self, feed: str, objects: Iterable[StoredObject]) -> int:
        rows = [
            (o.feed, o.id, o.type, o.external_id, o.name, o.tlp.value, json.dumps(o.payload))
            for o in objects
        ]

        def work(conn: sqlite3.Connection) -> None:
            conn.execute("BEGIN")
            try:
                conn.execute("DELETE FROM intel_objects WHERE feed = ?", (feed,))
                conn.executemany(
                    "INSERT OR REPLACE INTO intel_objects (feed, id, type, external_id, name, tlp,"
                    " payload) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    rows,
                )
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")

        await self._db.run(work)
        return len(rows)

    async def find_objects(self, query: str, *, limit: int = 5) -> list[StoredObject]:
        """Objects by exact external ID, else exact name, else name substring."""
        query = query.strip()
        for sql, param in (
            ("external_id = ? COLLATE NOCASE", query),
            ("name = ? COLLATE NOCASE", query),
            ("name LIKE ? ESCAPE '\\'", f"%{_escape_like(query)}%"),
        ):
            rows = await self._db.fetchall(
                f"SELECT * FROM intel_objects WHERE {sql} AND type NOT LIKE 'relationship'"  # noqa: S608
                " ORDER BY external_id LIMIT ?",
                (param, limit),
            )
            if rows:
                return [_object(row) for row in rows]
        return []

    async def has_objects(self) -> bool:
        return await self._db.fetchone("SELECT 1 FROM intel_objects LIMIT 1") is not None

    # --- feed state

    async def feed_state(self, name: str) -> FeedState | None:
        row = await self._db.fetchone("SELECT * FROM feed_state WHERE name = ?", (name,))
        return _state(row) if row else None

    async def feed_states(self) -> list[FeedState]:
        return [_state(row) for row in await self._db.fetchall("SELECT * FROM feed_state")]

    async def set_feed_state(
        self, name: str, *, cursor: str | None, object_count: int, error: str | None
    ) -> None:
        await self._db.execute(
            "INSERT INTO feed_state (name, last_sync, cursor, object_count, last_error)"
            " VALUES (?, ?, ?, ?, ?) ON CONFLICT (name) DO UPDATE SET"
            " last_sync = excluded.last_sync,"
            " cursor = COALESCE(excluded.cursor, feed_state.cursor),"
            " object_count = excluded.object_count, last_error = excluded.last_error",
            (name, time.time(), cursor, object_count, error),
        )


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _indicator(row: sqlite3.Row) -> StoredIndicator:
    valid_until = row["valid_until"]
    return StoredIndicator(
        feed=row["feed"],
        ioc_type=IoCType(row["ioc_type"]),
        value=row["value"],
        tlp=TLP(row["tlp"]),
        verdict=Verdict(row["verdict"]),
        label=row["label"],
        source_ref=row["source_ref"],
        valid_until=datetime.fromtimestamp(valid_until).astimezone() if valid_until else None,
    )


def _object(row: sqlite3.Row) -> StoredObject:
    return StoredObject(
        feed=row["feed"],
        id=row["id"],
        type=row["type"],
        external_id=row["external_id"],
        name=row["name"],
        tlp=TLP(row["tlp"]),
        payload=json.loads(row["payload"]),
    )


def _state(row: sqlite3.Row) -> FeedState:
    return FeedState(
        name=row["name"],
        last_sync=row["last_sync"],
        cursor=row["cursor"],
        object_count=row["object_count"],
        last_error=row["last_error"],
    )
