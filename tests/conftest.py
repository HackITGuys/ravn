"""Shared test fixtures. No test may reach the network (NFR-MAINT-04)."""

from __future__ import annotations

import json
import socket
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from ravn.config import Settings
from ravn.core.db import Database
from ravn.intel.store import IntelStore
from ravn.providers.base import BaseProvider

FIXTURES = Path(__file__).parent / "providers" / "fixtures"
REPO = Path(__file__).resolve().parents[1]


class FakeRedis:
    """In-memory stand-in for `redis.asyncio.Redis`: the subset `ReplyCache` and `EventLog` use.

    Honours `ex`/`expire` against the wall clock, so TTL behaviour is testable without a
    server. Set `fail` to simulate an outage.
    """

    def __init__(self) -> None:
        self.store: dict[str, str] = {}
        self.sets: dict[str, set[str]] = {}
        self.lists: dict[str, list[str]] = {}
        self.expires: dict[str, float] = {}
        self.fail = False

    def _alive(self, name: str) -> bool:
        deadline = self.expires.get(name)
        return deadline is None or deadline > time.time()

    def _check(self) -> None:
        if self.fail:
            raise ConnectionError("redis is down")

    async def get(self, name: str) -> str | None:
        self._check()
        return self.store.get(name) if self._alive(name) else None

    async def mget(self, names: list[str]) -> list[str | None]:
        self._check()
        return [self.store.get(name) if self._alive(name) else None for name in names]

    async def set(self, name: str, value: str, ex: int | None = None) -> None:
        self._check()
        self.store[name] = value
        if ex is None:
            self.expires.pop(name, None)
        else:
            self.expires[name] = time.time() + ex

    async def sadd(self, name: str, *values: str) -> int:
        self._check()
        self.sets.setdefault(name, set()).update(values)
        return len(values)

    async def smembers(self, name: str) -> set[str]:
        self._check()
        return set(self.sets.get(name, set())) if self._alive(name) else set()

    async def rpush(self, name: str, *values: str) -> int:
        self._check()
        self.lists.setdefault(name, []).extend(values)
        return len(self.lists[name])

    async def lrange(self, name: str, start: int, stop: int) -> list[str]:
        self._check()
        if not self._alive(name):
            return []
        items = self.lists.get(name, [])
        count = len(items)
        if start < 0:
            start = max(0, count + start)
        if stop < 0:
            stop = count + stop
        if stop < start:
            return []
        return items[start : stop + 1]

    async def expire(self, name: str, seconds: int) -> None:
        self._check()
        if name in self.store or name in self.sets or name in self.lists:
            self.expires[name] = time.time() + seconds

    async def delete(self, *names: str) -> None:
        self._check()
        for name in names:
            self.store.pop(name, None)
            self.sets.pop(name, None)
            self.lists.pop(name, None)
            self.expires.pop(name, None)

    async def ping(self) -> bool:
        self._check()
        return True

    async def aclose(self) -> None:
        pass


_LOOPBACK = ("127.0.0.1", "::1", "localhost")


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any outbound connection. Loopback stays allowed (asyncio uses it on Windows)."""
    real_connect = socket.socket.connect

    def guarded_connect(self: socket.socket, address: Any) -> Any:
        host = address[0] if isinstance(address, tuple) else address
        if host not in _LOOPBACK:
            raise RuntimeError(f"tests must not use the network (tried {address!r})")
        return real_connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Settings must come from the test, never from the developer's environment."""
    import os

    for key in list(os.environ):
        if key.startswith("RAVN_"):
            monkeypatch.delenv(key)


@pytest.fixture
def settings_factory(tmp_path: Path) -> Callable[..., Settings]:
    def make(**overrides: Any) -> Settings:
        values: dict[str, Any] = {
            "data_dir": tmp_path / "data",
            "config_dir": tmp_path / "config",
            "builtin_lookups_dir": REPO / "lookups",
        }
        values.update(overrides)
        return Settings(**values)

    return make


@pytest.fixture
def settings(settings_factory: Callable[..., Settings]) -> Settings:
    return settings_factory()


@pytest.fixture
def db() -> Iterator[Database]:
    database = Database(":memory:")
    yield database
    database.close()


@pytest.fixture
def fake_redis() -> FakeRedis:
    return FakeRedis()


@pytest.fixture
def store(db: Database) -> IntelStore:
    return IntelStore(db)


@pytest.fixture
async def http_client() -> Any:
    async with httpx.AsyncClient(follow_redirects=False) as client:
        yield client


@pytest.fixture
def make_provider(
    settings_factory: Callable[..., Settings], http_client: httpx.AsyncClient, store: IntelStore
) -> Callable[..., BaseProvider]:
    """A provider with test settings, the shared client, the in-memory store and no waits."""

    def make(cls: type[BaseProvider], **setting_values: Any) -> BaseProvider:
        return cls(settings_factory(**setting_values), http_client, store=store, wait_scale=0)

    return make


@pytest.fixture
def fixture_json() -> Callable[[str, str], Any]:
    def load(provider: str, case: str) -> Any:
        data = json.loads((FIXTURES / provider / f"{case}.json").read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.pop("_comment", None)
        return data

    return load
