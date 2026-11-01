"""Tests for the Example provider.

Requirements: FR-ENG-03, FR-ENG-09, FR-ENG-10, NFR-MAINT-04, NFR-SEC-01
Template from .claude/skills/add-provider. Replace `example`/`Example` and the fixture names.

Uses the shared fixtures from tests/conftest.py. Use the plain `@respx.mock` decorator: routes
are registered on respx's global router (`respx.get(...)`).

- make_provider(cls, **settings): a provider with test settings, the shared HTTP client,
  the in-memory intel store and no retry waits
- fixture_json(provider, case): loads tests/providers/fixtures/<provider>/<case>.json
"""

from __future__ import annotations

import httpx
import pytest
import respx
from ravn.providers.example import BASE_URL, ExampleProvider

from ravn.core.models import IoC, IoCType, Verdict

# Documentation address (RFC 5737). parse_ioc() would reject it, so build the IoC directly.
IOC = IoC(type=IoCType.IPV4, value="192.0.2.10", original="192.0.2.10")
ROUTE = f"{BASE_URL}ip/192.0.2.10"
API_KEY = "test-key"


@pytest.fixture
def provider(make_provider):
    return make_provider(ExampleProvider, example_api_key=API_KEY)


@respx.mock
async def test_malicious_response_gives_malicious_verdict(provider, fixture_json):
    respx.get(ROUTE).mock(
        return_value=httpx.Response(200, json=fixture_json("example", "malicious"))
    )

    finding = await provider.run_lookup(IOC, {})

    assert finding.status == "ok"
    assert finding.verdict is Verdict.MALICIOUS
    assert finding.tlp is ExampleProvider.default_tlp
    assert finding.facts, "expected at least one fact"


@respx.mock
async def test_low_score_is_not_called_harmless(provider, fixture_json):
    respx.get(ROUTE).mock(return_value=httpx.Response(200, json=fixture_json("example", "low")))

    finding = await provider.run_lookup(IOC, {})

    assert finding.verdict is Verdict.UNKNOWN  # a low score is not evidence of being harmless


@respx.mock
async def test_404_is_not_found(provider):
    respx.get(ROUTE).mock(return_value=httpx.Response(404))

    finding = await provider.run_lookup(IOC, {})

    assert finding.status == "not_found"


@respx.mock
async def test_auth_error_does_not_leak_key(provider):
    respx.get(ROUTE).mock(return_value=httpx.Response(401, json={"error": "invalid key"}))

    finding = await provider.run_lookup(IOC, {})

    assert finding.status == "error"
    assert API_KEY not in (finding.error or "")
    assert API_KEY not in str(finding.raw)


@respx.mock
async def test_429_retry_after_then_success(provider, fixture_json):
    route = respx.get(ROUTE).mock(
        side_effect=[
            httpx.Response(429, headers={"Retry-After": "1"}),
            httpx.Response(200, json=fixture_json("example", "low")),
        ]
    )

    finding = await provider.run_lookup(IOC, {})

    assert finding.status == "ok"
    assert route.call_count == 2


@respx.mock
async def test_repeated_5xx_is_error(provider):
    respx.get(ROUTE).mock(return_value=httpx.Response(503))

    finding = await provider.run_lookup(IOC, {})

    assert finding.status == "error"


@respx.mock
async def test_timeout_is_timeout(provider):
    respx.get(ROUTE).mock(side_effect=httpx.ConnectTimeout("timed out"))

    finding = await provider.run_lookup(IOC, {})

    assert finding.status == "timeout"


@respx.mock
async def test_malformed_json_is_error(provider):
    respx.get(ROUTE).mock(return_value=httpx.Response(200, text="<html>not json</html>"))

    finding = await provider.run_lookup(IOC, {})

    assert finding.status == "error"


@respx.mock
async def test_value_is_percent_encoded_in_path(provider, fixture_json):
    ioc = IoC(type=IoCType.IPV6, value="2001:db8::1", original="2001:db8::1")
    route = respx.get(f"{BASE_URL}ip/2001%3Adb8%3A%3A1").mock(
        return_value=httpx.Response(200, json=fixture_json("example", "low"))
    )

    await provider.run_lookup(ioc, {})

    assert route.called


def test_not_configured_without_key(make_provider):
    provider = make_provider(ExampleProvider, example_api_key=None)

    assert provider.is_configured() is False
