"""The engine: recognition, results, refusals (src/ravn/core/engine.py)."""

from __future__ import annotations

import pytest

from ravn.core.engine import LookupRefusedError
from ravn.core.ioc import IoCError
from ravn.core.models import Request, Verdict
from ravn.services import Services


def make_request(lookup: str = "ip") -> Request:
    return Request(lookup=lookup)


async def test_run_recognises_and_stores(services: Services) -> None:
    result = await services.engine.run(make_request(), "8.8.8.8")
    assert result.ioc.value == "8.8.8.8"
    assert result.verdict == Verdict.UNKNOWN  # no in-process sources (ADR-0022)
    assert await services.results.get(result.id) is not None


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


async def test_unknown_function_is_refused(services: Services) -> None:
    with pytest.raises(LookupRefusedError):
        await services.engine.run(make_request("nope"), "8.8.8.8")


async def test_invalid_value_is_an_ioc_error(services: Services) -> None:
    with pytest.raises(IoCError):
        await services.engine.run(make_request(), "not-an-ip")
