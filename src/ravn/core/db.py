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
    created_at REAL NOT NULL,
    payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS results_created ON results (created_at);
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


_SCHEMA_VERSION = 3
"""3 made `Finding.error` an `ErrorInfo` object (code/type/message), so stored cache and
result payloads no longer parse. 2 renamed `TaskResult.task` to `LookupResult.lookup`."""


def _migrate(conn: sqlite3.Connection) -> None:
    """Recreate tables whose payload shape changed. Results only live 24 h, so they are cheap."""
    version = int(conn.execute("PRAGMA user_version").fetchone()[0])
    if version < _SCHEMA_VERSION:
        conn.execute("DROP TABLE IF EXISTS results")
        conn.execute("DROP TABLE IF EXISTS cache")
        conn.execute(f"PRAGMA user_version = {_SCHEMA_VERSION}")


def _drop_legacy(conn: sqlite3.Connection) -> None:
    """Drop tables whose shape predates the API-only scope (ADR-0008).

    Results live for `RAVN_RESULT_RETENTION` (24 h by default) and per-user preferences are
    gone with the chat interfaces, so recreating them is cheaper than migrating them.
    """
    columns = {row[1] for row in conn.execute("PRAGMA table_info(results)")}
    if columns and "platform" in columns:
        conn.execute("DROP TABLE results")
    conn.execute("DROP TABLE IF EXISTS user_prefs")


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
            _drop_legacy(self._conn)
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
