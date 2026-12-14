"""The task event log: Redis when it is configured, SQLite as the fallback (ADR-0015).

Two interchangeable backends implement `EventStore`:

- `EventLog` — one Redis list per task under `<prefix>:events:<task id>` (`RPUSH` returns the
  new length, which is the event's `seq`, so `seq` is the list position and the `after`
  cursor maps straight onto `LRANGE`). Every append refreshes the key's expiry to the event
  retention, so an abandoned log disappears on its own. This is the primary backend when
  `RAVN_REDIS_URL` is set: the log survives a restart and is shared through one client with
  the reply cache.
- `SqliteEventLog` — the `task_events` table, one row per event with a per-task `seq`. This is
  the fallback when Redis is not configured: the log is persisted but local to the process's
  `/data` volume, exactly as it was before Redis existed.

`TaskStore` picks one at construction: Redis when it has an `EventLog`, else SQLite. A Redis
*outage* does not switch backends mid-run: a failed append is logged and lost, a failed read
answers empty — the task itself never fails (the same philosophy as the reply cache, ADR-0014).
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol

from pydantic import BaseModel
from redis.asyncio import Redis

from ravn.core.db import Database
from ravn.logging import get_logger
from ravn.util import utcnow

log = get_logger(__name__)

EventKind = Literal["queued", "started", "target_started", "target_finished", "finished", "failed"]


class TaskEvent(BaseModel):
    seq: int
    """1-based position in the task's log: what `after` cursors refer to."""

    at: datetime
    kind: EventKind
    payload: dict[str, Any] = {}


def _text(value: Any) -> str:
    return value.decode() if isinstance(value, bytes) else str(value)


class EventStore(Protocol):
    """The one interface `TaskStore` needs: append, read with a cursor, purge."""

    async def append(self, task_id: str, kind: EventKind, payload: dict[str, Any]) -> TaskEvent: ...

    async def read(self, task_id: str, after: int = 0, limit: int = 200) -> list[TaskEvent]: ...

    async def purge(self, task_ids: Iterable[str], event_cutoff: float) -> None:
        """Remove the logs of the given (expired) tasks, and whatever is older than
        `event_cutoff`."""


class EventLog:
    """The event log in Redis: one list per task. Primary backend (ADR-0015)."""

    def __init__(
        self,
        client: Redis,
        *,
        prefix: str = "ravn",
        retention: timedelta = timedelta(hours=24),
    ) -> None:
        self._redis = client
        self._prefix = prefix
        self._retention = retention

    def key(self, task_id: str) -> str:
        """The list one task's events live in."""
        return f"{self._prefix}:events:{task_id}"

    async def append(self, task_id: str, kind: EventKind, payload: dict[str, Any]) -> TaskEvent:
        """Append one event and return it with its `seq`; on an outage the event is lost."""
        entry = json.dumps({"at": time.time(), "kind": kind, "payload": payload}, default=str)
        key = self.key(task_id)
        seconds = int(self._retention.total_seconds())
        try:
            seq = int(await self._redis.rpush(key, entry))
            if seconds > 0:
                await self._redis.expire(key, seconds)
        except Exception:
            log.warning("event log write failed; the event is lost", exc_info=True)
            return TaskEvent(seq=0, at=utcnow(), kind=kind, payload=payload)
        return TaskEvent(seq=seq, at=utcnow(), kind=kind, payload=payload)

    async def read(self, task_id: str, after: int = 0, limit: int = 200) -> list[TaskEvent]:
        """The events after `after`, oldest first; an outage answers an empty page."""
        try:
            rows = await self._redis.lrange(self.key(task_id), after, after + limit - 1)
        except Exception:
            log.warning("event log read failed; answering an empty page", exc_info=True)
            return []
        events: list[TaskEvent] = []
        for offset, raw in enumerate(rows):
            try:
                data = json.loads(_text(raw))
                events.append(
                    TaskEvent(
                        seq=after + offset + 1,
                        at=datetime.fromtimestamp(float(data["at"]), UTC),
                        kind=data["kind"],
                        payload=data["payload"],
                    )
                )
            except ValueError, KeyError, TypeError:
                log.warning("event log entry is unreadable; skipping it")
        return events

    async def purge(self, task_ids: Iterable[str], event_cutoff: float) -> None:
        """Drop the logs of purged tasks; key expiry already handles event age."""
        keys = [self.key(task_id) for task_id in task_ids]
        if not keys:
            return
        try:
            await self._redis.delete(*keys)
        except Exception:
            log.warning("event log delete failed", exc_info=True)


class SqliteEventLog:
    """The event log in the `task_events` table: the fallback when Redis is not set."""

    def __init__(self, db: Database) -> None:
        self._db = db

    async def append(self, task_id: str, kind: EventKind, payload: dict[str, Any]) -> TaskEvent:
        def work(conn: Any) -> int:
            row = conn.execute(
                "SELECT COALESCE(MAX(seq), 0) FROM task_events WHERE task_id = ?", (task_id,)
            ).fetchone()
            seq = int(row[0]) + 1
            conn.execute(
                "INSERT INTO task_events (task_id, seq, at, kind, payload) VALUES (?, ?, ?, ?, ?)",
                (task_id, seq, time.time(), kind, json.dumps(payload)),
            )
            return seq

        seq = await self._db.run(work)
        return TaskEvent(seq=seq, at=utcnow(), kind=kind, payload=payload)

    async def read(self, task_id: str, after: int = 0, limit: int = 200) -> list[TaskEvent]:
        rows = await self._db.fetchall(
            "SELECT seq, at, kind, payload FROM task_events WHERE task_id = ? AND seq > ?"
            " ORDER BY seq LIMIT ?",
            (task_id, after, limit),
        )
        return [
            TaskEvent(
                seq=int(row["seq"]),
                at=datetime.fromtimestamp(row["at"], UTC),
                kind=row["kind"],
                payload=json.loads(row["payload"]),
            )
            for row in rows
        ]

    async def purge(self, task_ids: Iterable[str], event_cutoff: float) -> None:
        ids = list(task_ids)
        if ids:
            # The placeholders are generated here, never taken from the caller: no injection.
            placeholders = ",".join("?" * len(ids))
            await self._db.execute(
                f"DELETE FROM task_events WHERE task_id IN ({placeholders})",  # noqa: S608
                (*ids,),
            )
        await self._db.execute("DELETE FROM task_events WHERE at < ?", (event_cutoff,))
