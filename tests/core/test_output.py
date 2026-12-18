"""The lookup response envelope (src/ravn/core/output.py)."""

from __future__ import annotations

import pytest

from ravn.core.models import Request, Verdict
from ravn.core.output import response_of
from ravn.services import Services


async def test_response_envelope(services: Services) -> None:
    request = Request(lookup="ip")
    results = await services.engine.run_targets(
        request, services.engine.targets(services.lookups.get("ip"), "8.8.8.9")
    )  # type: ignore[arg-type]
    response = response_of(results, callback_secret="abc")
    assert response.lookup == "ip"
    assert response.targets == 1
    assert response.results[0].ioc.value == "8.8.8.9"
    assert response.results[0].verdict == Verdict.UNKNOWN
    assert response.callback_secret == "abc"


def test_empty_results_are_rejected() -> None:
    with pytest.raises(ValueError):
        response_of([])
