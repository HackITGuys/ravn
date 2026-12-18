"""The lookup cache: per-(function, indicator) answers with a retention TTL (ADR-0025)."""

from __future__ import annotations

import time
from datetime import timedelta

from ravn.core.db import Database
from ravn.core.models import IoC, IoCType, LookupResult, Request, Verdict
from ravn.core.stores import LookupCache, cache_key
from ravn.util import utcnow


def make_result(lookup: str, value: str, ioc_type: IoCType = IoCType.IPV4) -> LookupResult:
    ioc = IoC(type=ioc_type, value=value, original=value)
    return LookupResult(
        id="018f0000-0000-7000-8000-000000000000",
        lookup=lookup,
        ioc=ioc,
        request=Request(lookup=lookup),
        verdict=Verdict.UNKNOWN,
        started_at=utcnow(),
        finished_at=utcnow(),
    )


async def test_put_and_get_roundtrip(db: Database) -> None:
    cache = LookupCache(db, timedelta(hours=1))
    result = make_result("ip", "8.8.8.8")
    await cache.put(result)
    cached = await cache.get("ip", result.ioc)
    assert cached is not None
    assert cached.id == result.id and cached.ioc.value == "8.8.8.8"


async def test_key_separates_functions_and_types(db: Database) -> None:
    cache = LookupCache(db, timedelta(hours=1))
    ip_result = make_result("ip", "8.8.8.8")
    hash_result = make_result("hash", "8.8.8.8", IoCType.SHA256)
    await cache.put(ip_result)
    await cache.put(hash_result)
    assert cache_key("ip", ip_result.ioc) != cache_key("hash", hash_result.ioc)
    assert (await cache.get("hash", ip_result.ioc)) is None  # right value, wrong function
    assert (await cache.get("ip", ip_result.ioc)) is not None  # exact key: hit
    other_type = IoC(type=IoCType.DOMAIN, value="8.8.8.8", original="8.8.8.8")
    assert (await cache.get("ip", other_type)) is None  # the ioc type is part of the key


async def test_missing_key_is_none(db: Database) -> None:
    cache = LookupCache(db, timedelta(hours=1))
    assert (
        await cache.get("ip", IoC(type=IoCType.IPV4, value="1.1.1.1", original="1.1.1.1")) is None
    )


async def test_expired_entry_is_dropped(db: Database) -> None:
    cache = LookupCache(db, timedelta(seconds=0))  # everything is already expired
    result = make_result("ip", "8.8.8.8")
    await cache.put(result)
    assert await cache.get("ip", result.ioc) is None
    rows = await db.fetchall("SELECT key FROM lookup_cache")
    assert rows == []


async def test_purge_removes_only_expired(db: Database) -> None:
    cache = LookupCache(db, timedelta(hours=1))
    old = make_result("ip", "8.8.8.8")
    await db.execute(
        "INSERT INTO lookup_cache (key, created_at, payload) VALUES (?, ?, ?)",
        (cache_key("ip", old.ioc), time.time() - 7200, old.model_dump_json()),
    )
    fresh = make_result("domain", "example.com", IoCType.DOMAIN)
    await cache.put(fresh)
    await cache.purge()
    rows = await db.fetchall("SELECT key FROM lookup_cache")
    assert [row["key"] for row in rows] == [cache_key("domain", fresh.ioc)]
