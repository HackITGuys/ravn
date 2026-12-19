"""The single SQLite database (docs/architecture.md §8). All access goes through a thread."""

from __future__ import annotations

import asyncio
import sqlite3
import threading
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS lookup_cache (
    key TEXT PRIMARY KEY,
    result_id TEXT,
    created_at REAL NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS lookup_cache_created ON lookup_cache (created_at);
CREATE INDEX IF NOT EXISTS lookup_cache_result_id ON lookup_cache (result_id);
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    state TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS tasks_state ON tasks (state, created_at);
CREATE TABLE IF NOT EXISTS task_events (
    task_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    at REAL NOT NULL,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (task_id, seq)
);
CREATE TABLE IF NOT EXISTS api_tokens (
    access_key TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at REAL NOT NULL,
    revoked_at REAL,
    last_used_at REAL
);
CREATE TABLE IF NOT EXISTS bot_credentials (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    description TEXT NOT NULL,
    start_date REAL NOT NULL,
    registered_days INTEGER,
    credential_hash TEXT NOT NULL,
    revoked_at REAL,
    last_used_at REAL
);
"""

_SCHEMA_VERSION = 7
"""4 removed the provider cache, the intel store and the feed state with ADR-0022 and added
`api_tokens` (ADR-0023). 5 replaced the stored results with the per-indicator lookup cache
(ADR-0025): results are not stored by id anymore, only individual lookups are cached. 6 added
`bot_credentials` for signed bot tokens and webhooks (ADR-0026). 7 added `result_id` to
`lookup_cache` so a cached result can be retrieved by its id."""


def _migrate(conn: sqlite3.Connection) -> None:
    """Drop tables whose shape predates the current scope; their data is disposable."""
    version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    if version < _SCHEMA_VERSION:
        for table in (
            "cache",
            "intel_indicators",
            "intel_objects",
            "feed_state",
            "user_prefs",
            "results",
        ):
            conn.execute(f"DROP TABLE IF EXISTS {table}")
        if version < 7:
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='lookup_cache'"
                )
            }
            if tables:
                cols = {row[1] for row in conn.execute("PRAGMA table_info(lookup_cache)")}
                if "result_id" not in cols:
                    conn.execute("ALTER TABLE lookup_cache ADD COLUMN result_id TEXT")
        conn.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")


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
            _migrate(self._conn)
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
