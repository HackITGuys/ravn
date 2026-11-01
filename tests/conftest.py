"""Shared test fixtures. No test may reach the network (NFR-MAINT-04)."""

from __future__ import annotations

import json
import socket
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
            "builtin_tasks_dir": REPO / "tasks",
            "discord_enabled": False,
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
