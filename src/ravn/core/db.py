"""The single SQLite database (docs/architecture.md §8). All access goes through a thread."""

from __future__ import annotations

import asyncio
import sqlite3
import threading
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS cache (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    expires_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS results (
    id TEXT PRIMARY KEY,
    team TEXT,
    platform TEXT NOT NULL,
    channel_id TEXT,
    user_id TEXT NOT NULL,
    created_at REAL NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS results_latest ON results (platform, channel_id, user_id, created_at);
CREATE TABLE IF NOT EXISTS user_prefs (
    platform TEXT NOT NULL,
    user_id TEXT NOT NULL,
    locale TEXT NOT NULL,
    PRIMARY KEY (platform, user_id)
);
CREATE TABLE IF NOT EXISTS intel_indicators (
    feed TEXT NOT NULL,
    ioc_type TEXT NOT NULL,
    value TEXT NOT NULL,
    tlp TEXT NOT NULL,
    verdict TEXT NOT NULL,
    label TEXT NOT NULL,
    source_ref TEXT,
    valid_until REAL,
    first_seen REAL NOT NULL,
    PRIMARY KEY (feed, ioc_type, value)
);
CREATE INDEX IF NOT EXISTS intel_lookup ON intel_indicators (ioc_type, value);
CREATE TABLE IF NOT EXISTS intel_objects (
    feed TEXT NOT NULL,
    id TEXT NOT NULL,
    type TEXT NOT NULL,
    external_id TEXT,
    name TEXT,
    tlp TEXT NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (feed, id)
);
CREATE INDEX IF NOT EXISTS intel_objects_external ON intel_objects (external_id);
CREATE INDEX IF NOT EXISTS intel_objects_name ON intel_objects (name COLLATE NOCASE);
CREATE TABLE IF NOT EXISTS feed_state (
    name TEXT PRIMARY KEY,
    last_sync REAL,
    cursor TEXT,
    object_count INTEGER NOT NULL DEFAULT 0,
    last_error TEXT
);
"""


class Database:
    """A thread-safe SQLite connection. Use `run()` for multi-statement work."""

    def __init__(self, path: Path | str) -> None:
        if isinstance(path, Path):
            path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            if str(path) != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(SCHEMA)

    def run_sync[T](self, fn: Callable[[sqlite3.Connection], T]) -> T:
        with self._lock:
            return fn(self._conn)

    async def run[T](self, fn: Callable[[sqlite3.Connection], T]) -> T:
        return await asyncio.to_thread(self.run_sync, fn)

    async def execute(self, sql: str, params: Sequence[Any] = ()) -> None:
        await self.run(lambda conn: conn.execute(sql, params))

    async def fetchone(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Row | None:
        row: sqlite3.Row | None = await self.run(lambda conn: conn.execute(sql, params).fetchone())
        return row

    async def fetchall(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        return await self.run(lambda conn: conn.execute(sql, params).fetchall())

    async def executemany(self, sql: str, rows: Iterable[Sequence[Any]]) -> None:
        def work(conn: sqlite3.Connection) -> None:
            conn.execute("BEGIN")
            try:
                conn.executemany(sql, rows)
            except BaseException:
                conn.execute("ROLLBACK")
                raise
            conn.execute("COMMIT")

        await self.run(work)

    def close(self) -> None:
        with self._lock:
            self._conn.close()
