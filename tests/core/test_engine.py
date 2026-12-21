"""The engine: recognition, the lookup cache, per-function serialization, refusals."""

from __future__ import annotations

import asyncio

import pytest

from ravn.core.engine import LookupRefusedError
from ravn.core.ioc import IoCError
from ravn.core.models import IoCType, Request, Verdict
from ravn.services import Services


def make_request(lookup: str = "ip") -> Request:
    return Request(lookup=lookup)


async def test_run_recognises_and_caches(services: Services) -> None:
    result = await services.engine.run(make_request(), "8.8.8.8")
    assert result.ioc.value == "8.8.8.8"
    assert result.verdict == Verdict.UNKNOWN  # no in-process sources (ADR-0022)
    cached = await services.cache.get("ip", result.ioc)
    assert cached is not None and cached.id == result.id


async def test_repeat_question_is_answered_from_the_cache(services: Services) -> None:
    first = await services.engine.run(make_request(), "8.8.8.8")
    second = await services.engine.run(make_request(), "8.8.8.8")
    assert second.id == first.id  # same cached lookup, not a second run


async def test_run_targets_whole_cidr_by_default_exploded_on_request(services: Services) -> None:
    """ADR-0030: a CIDR is one whole-range target by default; explode=True expands it."""
    definition = services.lookups.get("ip")
    assert definition is not None
    targets = services.engine.targets(definition, "8.8.8.0/30")
    assert [(t.type.value, t.value) for t in targets] == [("cidr", "8.8.8.0/30")]
    results = await services.engine.run_targets(make_request(), targets)
    assert len(results) == 1
    assert results[0].ioc.type is IoCType.CIDR
    # whole-range mode queries only the CIDR-capable providers, the rest are skipped
    assert {e.provider for e in results[0].entries} == {"shodan", "criminalip", "ipinfo"}
    exploded = services.engine.targets(definition, "8.8.8.0/30", explode=True)
    assert len(exploded) == 2  # network and broadcast addresses are not usable
    results = await services.engine.run_targets(make_request(), exploded)
    assert len(results) == 2


async def test_run_provider_queries_only_that_provider(services: Services) -> None:
    """ADR-0030: the dedicated per-provider call runs one provider and caches it separately."""
    results = await services.engine.run_provider(make_request(), "shodan", "8.8.8.8")
    assert len(results) == 1
    assert [e.provider for e in results[0].entries] == ["shodan"]
    assert results[0].request.provider == "shodan"
    cached = await services.cache.get("ip", results[0].ioc, "shodan")
    assert cached is not None and cached.id == results[0].id
    # the combined lookup of the same indicator is a different cache entry
    combined = await services.engine.run(make_request(), "8.8.8.8")
    assert combined.id != results[0].id
    # the combined fan-out is cached under its own scope, separate from the provider's
    combined_cached = await services.cache.get("ip", results[0].ioc)
    assert combined_cached is not None and combined_cached.id == combined.id
    assert {e.provider for e in combined.entries} != {"shodan"}


async def test_run_provider_refusals(services: Services) -> None:
    with pytest.raises(LookupRefusedError):  # unknown provider
        await services.engine.run_provider(make_request(), "nope", "8.8.8.8")
    with pytest.raises(LookupRefusedError):  # provider answers no domain
        await services.engine.run_provider(make_request("domain"), "abuseipdb", "example.com")
    with pytest.raises(LookupRefusedError):  # provider answers no cidr, whole range
        await services.engine.run_provider(make_request(), "abuseipdb", "8.8.8.0/24")
    results = await services.engine.run_provider(
        make_request(), "abuseipdb", "8.8.8.0/30", explode=True
    )
    assert len(results) == 2  # exploded, the provider answers the individual addresses


async def test_run_provider_whole_cidr(services: Services) -> None:
    results = await services.engine.run_provider(make_request(), "criminalip", "8.8.8.0/24")
    assert results[0].ioc.type is IoCType.CIDR
    assert [e.provider for e in results[0].entries] == ["criminalip"]


async def test_run_targets_deduplicates(services: Services) -> None:
    definition = services.lookups.get("ip")
    assert definition is not None
    targets = services.engine.targets(definition, "8.8.8.8")
    results = await services.engine.run_targets(make_request(), [*targets, *targets])
    assert len(results) == 1


async def test_same_function_lookups_serialize(
    services: Services, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR-0025: same-type lookups run one at a time, so the cache is never bypassed twice."""
    original_put = services.cache.put
    active = 0
    max_active = 0

    async def slow_put(result: object) -> None:
        nonlocal active, max_active
        active += 1
        max_active = max(max_active, active)
        await asyncio.sleep(0.01)
        try:
            await original_put(result)  # type: ignore[arg-type]
        finally:
            active -= 1

    monkeypatch.setattr(services.cache, "put", slow_put)
    await asyncio.gather(
        services.engine.run(make_request("ip"), "8.8.8.8"),
        services.engine.run(make_request("ip"), "9.9.9.9"),
    )
    assert max_active == 1


async def test_different_functions_run_in_parallel(
    services: Services, monkeypatch: pytest.MonkeyPatch
) -> None:
    original_put = services.cache.put
    active = 0
    max_active = 0

    async def slow_put(result: object) -> None:
        nonlocal active, max_active
        active += 1
        max_active = max(max_active, active)
        await asyncio.sleep(0.01)
        try:
            await original_put(result)  # type: ignore[arg-type]
        finally:
            active -= 1

    monkeypatch.setattr(services.cache, "put", slow_put)
    await asyncio.gather(
        services.engine.run(make_request("ip"), "8.8.8.8"),
        services.engine.run(make_request("domain"), "example.com"),
    )
    assert max_active == 2


async def test_unknown_function_is_refused(services: Services) -> None:
    with pytest.raises(LookupRefusedError):
        await services.engine.run(make_request("nope"), "8.8.8.8")


async def test_invalid_value_is_an_ioc_error(services: Services) -> None:
    with pytest.raises(IoCError):
        await services.engine.run(make_request(), "not-an-ip")
