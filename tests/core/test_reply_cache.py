"""The persistent Redis reply cache (FR-ENG-14, ADR-0014) and the `no_cache` override."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from datetime import timedelta
from typing import Any, ClassVar

import httpx
import pytest
from test_engine import function, lookup_set

from conftest import FakeRedis
from ravn.config import Settings
from ravn.core.cache import ReplyCache
from ravn.core.db import Database
from ravn.core.engine import Engine
from ravn.core.lookups import LookupDef
from ravn.core.models import Finding, IoC, IoCType, Request, Verdict
from ravn.core.stores import ResultStore
from ravn.providers.base import BaseProvider, fact

IP = IoC(type=IoCType.IPV4, value="8.8.8.8", original="8.8.8.8")
URL = IoC(
    type=IoCType.URL, value="https://example.com/mal.exe", original="https://example.com/mal.exe"
)
MD5 = IoC(
    type=IoCType.MD5,
    value="d41d8cd98f00b204e9800998ecf8427e",
    original="d41d8cd98f00b204e9800998ecf8427e",
)
SHA256 = IoC(
    type=IoCType.SHA256,
    value="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    original="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
)


def _finding(provider: str, ioc: IoC, verdict: Verdict = Verdict.MALICIOUS, **raw: Any) -> Finding:
    return Finding.model_validate(
        {
            "provider": provider,
            "provider_name": provider,
            "ioc": ioc.model_dump(mode="json"),
            "status": "ok",
            "verdict": verdict.value,
            "tlp": "clear",
            "raw": raw,
            "fetched_at": "2026-01-01T00:00:00Z",
        }
    )


def counting_provider(
    name: str,
    calls: list[str],
    *,
    types: frozenset[IoCType] = frozenset({IoCType.IPV4, IoCType.URL, IoCType.MD5, IoCType.SHA256}),
    can_submit: bool = False,
    raises: Exception | None = None,
    raw: Mapping[str, Any] | None = None,
) -> type[BaseProvider]:
    class Fake(BaseProvider):
        ioc_types: ClassVar[frozenset[IoCType]] = types
        supports_submit: ClassVar[bool] = can_submit

        def is_configured(self) -> bool:
            return True

        async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
            calls.append(ioc.value)
            if raises is not None:
                raise raises
            return self.finding(
                ioc, verdict=Verdict.MALICIOUS, facts=[fact("Label", name)], raw=dict(raw or {})
            )

        async def submit(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
            calls.append("submit:" + ioc.value)
            return self.finding(ioc, verdict=Verdict.SUSPICIOUS, facts=[fact("Submitted to", name)])

    Fake.name = name
    Fake.display_name = name.upper()
    return Fake


@pytest.fixture
def reply_cache(fake_redis: FakeRedis) -> ReplyCache:
    return ReplyCache(fake_redis, prefix="ravn")


@pytest.fixture
def make_cached_engine(
    settings_factory: Callable[..., Settings], db: Database, fake_redis: FakeRedis
) -> Callable[..., Engine]:
    def make(
        definitions: Sequence[LookupDef], providers: Sequence[type[BaseProvider]], **settings: Any
    ) -> Engine:
        config = settings_factory(**settings)
        client = httpx.AsyncClient()
        instances = {cls.name: cls(config, client) for cls in providers}
        return Engine(
            config,
            lookup_set(*definitions),
            instances,
            ResultStore(db, config.result_retention),
            reply_cache=ReplyCache(fake_redis, prefix="ravn"),
        )

    return make


def request(name: str, use_cache: bool = True) -> Request:
    return Request(lookup=name, use_cache=use_cache)


# --- ReplyCache itself -----------------------------------------------------------------


async def test_ping_reports_whether_redis_answers(
    reply_cache: ReplyCache, fake_redis: FakeRedis
) -> None:
    """The startup connection check: True when Redis answers, False on an outage."""
    assert await reply_cache.ping() is True
    fake_redis.fail = True
    assert await reply_cache.ping() is False


async def test_reply_round_trip_and_expiry(reply_cache: ReplyCache, fake_redis: FakeRedis) -> None:
    finding = _finding("p", IP)
    key = reply_cache.reply_key("lookup", "ip", IP)
    assert await reply_cache.get_reply(key) is None
    await reply_cache.set_reply(key, [finding], timedelta(hours=72))
    assert await reply_cache.get_reply(key) == [finding]
    assert reply_cache.hits == 1 and reply_cache.misses == 1

    fake_redis.expires[key] = 0  # expired
    assert await reply_cache.get_reply(key) is None

    await reply_cache.set_reply(key, [finding], timedelta(seconds=0))  # ttl <= 0: not stored
    assert await reply_cache.get_reply(key) is None
    assert reply_cache.hit_rate == pytest.approx(0.25)  # 1 hit, 3 misses


async def test_a_reply_is_split_into_one_key_per_queried_provider(
    reply_cache: ReplyCache, fake_redis: FakeRedis
) -> None:
    """ADR-0016: no giant blob — each provider that answered has its own key, and the
    reply key is only the ordered manifest of those providers."""
    key = reply_cache.reply_key("lookup", "ip", IP)
    findings = [
        _finding("alpha", IP),
        _finding("alpha", IP, verdict=Verdict.SUSPICIOUS),  # one provider, two findings
        _finding("beta", IP, verdict=Verdict.SUSPICIOUS),
    ]
    await reply_cache.set_reply(key, findings, timedelta(hours=1))

    assert fake_redis.lists[key] == ["alpha", "beta"]  # lookup order is kept
    assert set(fake_redis.store) == {
        reply_cache.provider_key(key, "alpha"),
        reply_cache.provider_key(key, "beta"),
    }
    alpha = await reply_cache.get_findings(reply_cache.provider_key(key, "alpha"))
    assert alpha == [findings[0], findings[1]]
    # A read resolves the manifest and merges the provider keys back into one reply.
    assert await reply_cache.get_reply(key) == findings


async def test_hash_index_points_at_the_reply(
    reply_cache: ReplyCache, fake_redis: FakeRedis
) -> None:
    finding = _finding("p", URL)
    key = reply_cache.reply_key("lookup", "url", URL)
    await reply_cache.set_reply(key, [finding], timedelta(hours=72), index=[MD5, SHA256])

    assert await reply_cache.indexed_replies(MD5) == [finding]
    assert await reply_cache.indexed_replies(SHA256) == [finding]
    assert await reply_cache.indexed_replies(IP) == []  # only hashes have an index

    # The index points at the provider key; when it expires, the member simply misses.
    provider_key = reply_cache.provider_key(key, "p")
    assert fake_redis.sets[f"ravn:idx:md5:{MD5.value}"] == {provider_key}
    fake_redis.expires[provider_key] = 0
    assert await reply_cache.indexed_replies(MD5) == []


async def test_unreadable_entry_is_a_miss(reply_cache: ReplyCache, fake_redis: FakeRedis) -> None:
    key = reply_cache.reply_key("lookup", "ip", IP)
    provider_key = reply_cache.provider_key(key, "p")
    await fake_redis.rpush(key, "p")
    await fake_redis.set(provider_key, "not json at all")
    assert await reply_cache.get_reply(key) is None
    assert await reply_cache.get_findings(provider_key) is None
    await fake_redis.set(provider_key, '{"unexpected": true}')
    assert await reply_cache.get_reply(key) is None


async def test_an_outage_degrades_to_misses(reply_cache: ReplyCache, fake_redis: FakeRedis) -> None:
    key = reply_cache.reply_key("lookup", "ip", IP)
    fake_redis.fail = True
    assert await reply_cache.get_reply(key) is None
    assert await reply_cache.indexed_replies(MD5) == []
    await reply_cache.set_reply(key, [_finding("p", IP)], timedelta(hours=1))  # must not raise


# --- the engine ------------------------------------------------------------------------


async def test_a_second_lookup_is_served_from_the_reply_cache(
    make_cached_engine: Callable[..., Engine],
    fake_redis: FakeRedis,
    settings_factory: Callable[..., Settings],
) -> None:
    """FR-ENG-14: one IoC identifier maps to the cached set of findings (the scans)."""
    calls: list[str] = []
    engine = make_cached_engine(
        [function("ip", ["p"])], [counting_provider("p", calls)], cache_ttl="72h"
    )
    first = await engine.run(request("ip"), "8.8.8.8")
    second = await engine.run(request("ip"), "8.8.8.8")

    assert calls == ["8.8.8.8"]  # the source was asked once
    assert not first.findings[0].cached
    assert second.findings[0].cached
    assert second.findings[0].verdict is Verdict.MALICIOUS
    assert second.verdict is Verdict.MALICIOUS

    key = ReplyCache(fake_redis).reply_key("lookup", "ip", IP)
    ttl = fake_redis.expires[key] - time.time()
    assert ttl == pytest.approx(72 * 3600, abs=5)  # a valid reply: RAVN_CACHE_TTL
    # The reply is split: the manifest plus one key per provider, all with that TTL.
    assert fake_redis.lists[key] == ["p"]
    provider_key = ReplyCache(fake_redis).provider_key(key, "p")
    assert provider_key in fake_redis.store
    assert fake_redis.expires[provider_key] - time.time() == pytest.approx(72 * 3600, abs=5)


async def test_a_failed_lookup_is_cached_for_much_less(
    make_cached_engine: Callable[..., Engine], fake_redis: FakeRedis
) -> None:
    calls: list[str] = []
    engine = make_cached_engine(
        [function("ip", ["p"])],
        [counting_provider("p", calls, raises=RuntimeError("boom"))],
        cache_ttl="72h",
        cache_error_ttl="5m",
    )
    first = await engine.run(request("ip"), "8.8.8.8")
    second = await engine.run(request("ip"), "8.8.8.8")

    assert first.findings[0].status == "error"
    assert calls == ["8.8.8.8"]  # the failure is cached too, so no second call
    assert second.findings[0].cached

    key = ReplyCache(fake_redis).reply_key("lookup", "ip", IP)
    ttl = fake_redis.expires[key] - time.time()
    assert ttl == pytest.approx(5 * 60, abs=5)  # much less than the 72 h of a valid reply
    assert fake_redis.expires[ReplyCache(fake_redis).provider_key(key, "p")] - time.time() == (
        pytest.approx(5 * 60, abs=5)
    )


async def test_no_cache_bypasses_read_and_write(
    make_cached_engine: Callable[..., Engine], fake_redis: FakeRedis
) -> None:
    calls: list[str] = []
    engine = make_cached_engine([function("ip", ["p"])], [counting_provider("p", calls)])

    await engine.run(request("ip"), "8.8.8.8")
    assert calls == ["8.8.8.8"]

    bypassed = await engine.run(request("ip", use_cache=False), "8.8.8.8")
    assert calls == ["8.8.8.8", "8.8.8.8"]  # the source was asked again
    assert not bypassed.findings[0].cached

    # ...and the bypass did not touch the cache: the next normal call is still a hit.
    again = await engine.run(request("ip"), "8.8.8.8")
    assert calls == ["8.8.8.8", "8.8.8.8"]
    assert again.findings[0].cached

    # A bypass-only run writes nothing either: no manifest, no provider key.
    other = IoC(type=IoCType.IPV4, value="9.9.9.9", original="9.9.9.9")
    await engine.run(request("ip", use_cache=False), "9.9.9.9")
    key = ReplyCache(fake_redis).reply_key("lookup", "ip", other)
    assert key not in fake_redis.lists
    assert not any(name.startswith(key) for name in fake_redis.store)


async def test_a_hash_lookup_is_answered_from_the_index(
    make_cached_engine: Callable[..., Engine], fake_redis: FakeRedis
) -> None:
    """A hash seen in a cached reply is indexed, so looking the hash up returns that reply."""
    calls: list[str] = []
    provider = counting_provider("src", calls, raw={"md5": MD5.value, "sha256": SHA256.value})
    engine = make_cached_engine(
        [
            function("url", ["src"], accepts=["url"]),
            function("hash", ["src"], accepts=["md5", "sha256"]),
        ],
        [provider],
    )

    await engine.run(request("url"), "https://example.com/mal.exe")
    assert calls == [URL.value]

    by_hash = await engine.run(request("hash"), MD5.value)
    assert calls == [URL.value]  # no new provider call: the cached reply answered it
    assert by_hash.ioc == MD5
    assert by_hash.findings[0].cached
    assert by_hash.findings[0].ioc == MD5
    assert by_hash.verdict is Verdict.MALICIOUS

    # The direct key of the hash lookup was never stored; the index served it.
    hash_key = ReplyCache(fake_redis).reply_key("lookup", "hash", MD5)
    assert hash_key not in fake_redis.lists
    assert not any(name.startswith(hash_key) for name in fake_redis.store)


async def test_scans_are_never_reply_cached(
    make_cached_engine: Callable[..., Engine], fake_redis: FakeRedis
) -> None:
    """ADR-0010: submitting always goes out, so a scan reply is not cached."""

    class _Empty(BaseProvider):
        name: ClassVar[str] = "lookup_src"
        display_name: ClassVar[str] = "LookupSrc"
        ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.URL})

        def is_configured(self) -> bool:
            return True

        async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
            calls.append(ioc.value)
            return self.not_found(ioc)

    calls: list[str] = []
    scanner = counting_provider("scanner", calls, can_submit=True, types=frozenset({IoCType.URL}))
    engine = make_cached_engine(
        [
            function("url", ["lookup_src"], accepts=["url"]),
            function("url", [], kind="scan", submit=["scanner"], accepts=["url"]),
        ],
        [_Empty, scanner],
    )
    scan_request = Request(lookup="url", kind="scan")
    await engine.run(scan_request, "https://example.com/mal.exe")
    await engine.run(scan_request, "https://example.com/mal.exe")
    # Both the lookup pass and the submit ran twice: nothing about a scan is cached.
    assert calls == [URL.value, "submit:" + URL.value, URL.value, "submit:" + URL.value]
    assert (
        fake_redis.store == {} and fake_redis.lists == {} and fake_redis.sets == {}
    )  # nothing cached


async def test_without_redis_there_is_no_reply_cache(
    make_cached_engine: Callable[..., Engine], fake_redis: FakeRedis
) -> None:
    """RAVN_REDIS_URL unset: the engine has no reply cache and simply never caches replies."""
    calls: list[str] = []
    engine = make_cached_engine([function("ip", ["p"])], [counting_provider("p", calls)])
    engine.reply_cache = None
    await engine.run(request("ip"), "8.8.8.8")
    await engine.run(request("ip"), "8.8.8.8")
    assert calls == ["8.8.8.8", "8.8.8.8"]
    assert fake_redis.store == {} and fake_redis.lists == {}
