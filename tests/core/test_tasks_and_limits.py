"""Task files (FR-ENG-01, FR-ENG-06), cache (FR-ENG-08) and rate limits (FR-ENG-09)."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from ravn.core.cache import Cache
from ravn.core.db import Database
from ravn.core.models import Finding, IoC, IoCType
from ravn.core.ratelimit import CircuitBreaker, Limiter, QuotaExhaustedError, RateLimit
from ravn.core.tasks import (
    MAX_SUBCOMMANDS,
    SYSTEM_COMMANDS,
    TaskFileError,
    load_tasks,
    validate_tasks,
)
from ravn.providers import provider_info

REPO = Path(__file__).resolve().parents[2]


def test_builtin_tasks_are_valid() -> None:
    tasks = load_tasks([REPO / "tasks"])
    assert {"ip", "domain", "url", "hash", "cve", "attack", "misp"} <= set(tasks)
    assert validate_tasks(tasks, provider_info()) == []
    assert len(tasks) + len(SYSTEM_COMMANDS) <= MAX_SUBCOMMANDS


def test_operator_tasks_override_builtins(tmp_path: Path) -> None:
    (tmp_path / "ip.yaml").write_text(
        "name: ip\nkind: lookup\ndescription: Custom\naccepts: [ipv4]\n"
        "providers: [{name: abuseipdb}]\n",
        encoding="utf-8",
    )
    tasks = load_tasks([REPO / "tasks", tmp_path])
    assert tasks["ip"].description == "Custom"


@pytest.mark.parametrize(
    "content",
    [
        "name: Bad Name\nkind: lookup\ndescription: x\naccepts: [ipv4]\nproviders: [{name: a}]\n",
        "name: help\nkind: lookup\ndescription: x\naccepts: [ipv4]\nproviders: [{name: a}]\n",
        "name: x\nkind: maybe\ndescription: x\naccepts: [ipv4]\nproviders: [{name: a}]\n",
        "name: x\nkind: lookup\ndescription: x\naccepts: []\nproviders: [{name: a}]\n",
        "name: x\nkind: lookup\ndescription: x\naccepts: [ipv4]\nproviders: []\nextra: 1\n",
        "{not yaml",
    ],
)
def test_invalid_task_files(tmp_path: Path, content: str) -> None:
    (tmp_path / "bad.yaml").write_text(content, encoding="utf-8")
    with pytest.raises(TaskFileError):
        load_tasks([tmp_path])


def test_validation_catches_wiring_mistakes(tmp_path: Path) -> None:
    (tmp_path / "t.yaml").write_text(
        "name: t\nkind: lookup\ndescription: x\naccepts: [cve]\n"
        "providers: [{name: nosuch}, {name: abuseipdb}]\nverdict: {weights: {other: 2}}\n",
        encoding="utf-8",
    )
    problems = validate_tasks(load_tasks([tmp_path]), provider_info())
    assert any("unknown provider 'nosuch'" in p for p in problems)
    assert any("'abuseipdb' supports none of" in p for p in problems)
    assert any("weights" in p for p in problems)


async def test_cache_round_trip_and_expiry(db: Database) -> None:
    cache = Cache(db)
    ioc = IoC(type=IoCType.IPV4, value="8.8.8.8", original="8.8.8.8")
    finding = Finding.model_validate(
        {
            "provider": "p",
            "provider_name": "P",
            "ioc": ioc,
            "status": "ok",
            "tlp": "green",
            "fetched_at": "2026-01-01T00:00:00Z",
        }
    )
    key = Cache.key("p", ioc, {"a": 1})
    assert key == Cache.key("p", ioc, {"a": 1}) != Cache.key("p", ioc, {"a": 2})
    assert await cache.get(key) is None
    await cache.set(key, finding, timedelta(hours=1))
    assert await cache.get(key) == finding
    await cache.set(key, finding, timedelta(seconds=-1))  # ttl <= 0: not stored, old entry kept
    assert cache.hit_rate == 0.5
    await db.execute("UPDATE cache SET expires_at = 0")
    assert await cache.get(key) is None


def test_circuit_breaker_opens_and_recovers() -> None:
    now = [0.0]
    breaker = CircuitBreaker(failures=2, cooldown=10, clock=lambda: now[0])
    breaker.record_failure()
    assert breaker.allow() and breaker.state == "closed"
    breaker.record_failure()
    assert not breaker.allow() and breaker.state == "open"
    now[0] = 11
    assert breaker.allow() and breaker.state == "half-open"
    breaker.record_success()
    assert breaker.state == "closed"


async def test_daily_quota() -> None:
    limiter = Limiter(RateLimit(per_day=2))
    await limiter.acquire()
    await limiter.acquire()
    assert limiter.remaining_today == 0
    with pytest.raises(QuotaExhaustedError):
        await limiter.acquire()


def test_rate_limit_windows() -> None:
    limit = RateLimit(per_second=1, per_minute=30, windows=((5, 30.0),))
    assert sorted(limit.all_windows()) == [(1, 1.0), (5, 30.0), (30, 60.0)]
