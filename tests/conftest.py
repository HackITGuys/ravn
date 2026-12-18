"""Shared test fixtures. No test may reach the network (NFR-MAINT-04)."""

from __future__ import annotations

import socket
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest

from ravn.config import Settings
from ravn.core.db import Database
from ravn.services import Services, build_services

REPO = Path(__file__).resolve().parents[1]


class FakeRedis:
    """In-memory stand-in for `redis.asyncio.Redis`: the subset `EventLog` uses.

    Honours `ex`/`expire` against the wall clock, so TTL behaviour is testable without a
    server. Set `fail` to simulate an outage.
    """

    def __init__(self) -> None:
        self.store: dict[str, str] = {}
        self.lists: dict[str, list[str]] = {}
        self.expires: dict[str, float] = {}
        self.fail = False

    def _alive(self, name: str) -> bool:
        deadline = self.expires.get(name)
        return deadline is None or deadline > time.time()

    def _check(self) -> None:
        if self.fail:
            raise ConnectionError("redis is down")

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
        if name in self.store or name in self.lists:
            self.expires[name] = time.time() + seconds

    async def delete(self, *names: str) -> None:
        self._check()
        for name in names:
            self.store.pop(name, None)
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


KEYLESS_PUBLIC_PROVIDERS = {"certsh.yaml", "caa.yaml", "ctlogs.yaml"}
"""Keyless providers that would make real HTTP calls in tests; covered by dedicated unit
tests in test_providers.py (which loads the real providers/ dir)."""


@pytest.fixture(scope="session")
def test_providers_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The builtin providers minus the keyless public ones."""
    import shutil

    src = REPO / "providers"
    dst = tmp_path_factory.mktemp("providers")
    for f in src.glob("*.yaml"):
        if f.name not in KEYLESS_PUBLIC_PROVIDERS:
            shutil.copy(f, dst / f.name)
    return dst


@pytest.fixture
def settings_factory(tmp_path: Path, test_providers_dir: Path) -> Callable[..., Settings]:
    def make(**overrides: Any) -> Settings:
        values: dict[str, Any] = {
            "data_dir": tmp_path / "data",
            "config_dir": tmp_path / "config",
            "builtin_lookups_dir": REPO / "lookups",
            "builtin_providers_dir": test_providers_dir,
            "api_token": "test-token",
            "admin_secret": "test-admin",
            "callback_master_secret": "test-callback-master",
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
def services(settings_factory: Callable[..., Settings], db: Database, fake_redis: Any) -> Services:
    settings = settings_factory(redis_url="redis://fake:6379/0")
    return build_services(settings, database=db, redis_client=fake_redis)
