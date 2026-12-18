"""The engine: recognition, the lookup cache, per-function serialization, refusals."""

from __future__ import annotations

import asyncio

import pytest

from ravn.core.engine import LookupRefusedError
from ravn.core.ioc import IoCError
from ravn.core.models import Request, Verdict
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


async def test_run_targets_expands_cidr(services: Services) -> None:
    definition = services.lookups.get("ip")
    assert definition is not None
    targets = services.engine.targets(definition, "8.8.8.0/30")
    assert len(targets) == 2  # network and broadcast addresses are not usable
    results = await services.engine.run_targets(make_request(), targets)
    assert len(results) == 2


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
