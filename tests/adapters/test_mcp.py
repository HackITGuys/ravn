"""MCP over Streamable HTTP (FR-IF-09, ADR-0012).

The tools are derived from the lookup set and answer with the raw payload of every source, so
these tests cover the tool list, the envelope, the failure modes and the transport itself.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import Any, ClassVar

import httpx
import pytest
from mcp.server.mcpserver.exceptions import ToolError

from ravn.adapters.api import create_app
from ravn.adapters.mcp import MCP_PATH, build_mcp
from ravn.config import Settings
from ravn.core.lookups import LookupDef, LookupSet
from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.providers.base import BaseProvider, fact
from ravn.services import Services, build_services

TOKEN = "api-token-for-tests"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
MCP_HEADERS = {**AUTH, "Accept": "application/json, text/event-stream"}
INITIALIZE: dict[str, Any] = {
    "protocolVersion": "2025-06-18",
    "capabilities": {},
    "clientInfo": {"name": "pytest", "version": "0"},
}


class _StubProvider(BaseProvider):
    """A source that answers with data, and keeps the payload it answered with."""

    name: ClassVar[str] = "abuseipdb"
    display_name: ClassVar[str] = "AbuseIPDB"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4, IoCType.IPV6})

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        return self.finding(
            ioc,
            verdict=Verdict.MALICIOUS,
            score=100,
            facts=[fact("Reports", "1254")],
            raw={"ipAddress": ioc.value, "abuseConfidenceScore": 100},
        )


class _NothingProvider(BaseProvider):
    name: ClassVar[str] = "seen"
    display_name: ClassVar[str] = "Seen"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset(
        {IoCType.IPV4, IoCType.IPV6, IoCType.DOMAIN}
    )

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        return self.not_found(ioc)


def _functions() -> LookupSet:
    """A small lookup set: one address function and one domain function, no scan."""
    ip = LookupDef.model_validate(
        {
            "name": "ip",
            "description": "Enrich an IP address, a CIDR block or a range",
            "accepts": ["ipv4", "ipv6"],
            "providers": [{"name": "seen"}, {"name": "abuseipdb"}],
        }
    )
    domain = LookupDef.model_validate(
        {
            "name": "domain",
            "description": "Enrich a domain",
            "accepts": ["domain"],
            "providers": [{"name": "seen"}],
        }
    )
    return LookupSet(lookups={"ip": ip, "domain": domain}, scans={})


@pytest.fixture
def services(settings_factory: Callable[..., Settings]) -> Services:
    built = build_services(settings_factory(api_token=TOKEN), database=":memory:")
    functions = _functions()
    built.lookups, built.engine.functions, built.runner.functions = functions, functions, functions
    built.engine.providers = {
        "abuseipdb": _StubProvider(built.settings, built.http),
        "seen": _NothingProvider(built.settings, built.http),
    }
    return built


def _answer(response: httpx.Response) -> dict[str, Any]:
    """The JSON-RPC message of a streamable-HTTP answer, which arrives as an SSE event."""
    for line in response.text.splitlines():
        if line.startswith("data:"):
            return json.loads(line.removeprefix("data:").strip())  # type: ignore[no-any-return]
    raise AssertionError(f"no data line in {response.text!r}")


async def test_every_lookup_function_is_a_tool_and_no_scan_is(
    settings_factory: Callable[..., Settings],
) -> None:
    """The shipped functions become tools; the scan family stays out (ADR-0011, ADR-0012)."""
    built = build_services(settings_factory(api_token=TOKEN), database=":memory:")
    tools = {tool.name: tool for tool in await build_mcp(built).list_tools()}
    assert set(tools) == {
        "lookup_ip",
        "lookup_domain",
        "lookup_url",
        "lookup_hash",
        "lookup_vulnerability",
    }
    ip = tools["lookup_ip"]
    assert ip.description == ("Enrich an IP address, a CIDR block or a range. Accepts: ipv4, ipv6.")
    schema = ip.input_schema
    assert schema["required"] == ["value"]
    assert set(schema["properties"]) == {"value", "tlp"}
    assert await built.aclose() is None


async def test_a_call_returns_the_raw_payload_of_every_source(services: Services) -> None:
    """The answer carries `data` as the source sent it, and no standardised facts."""
    result = await build_mcp(services).call_tool("lookup_ip", {"value": "8.8.8.8"})
    payload = json.loads(result.content[0].text)  # type: ignore[union-attr]
    assert payload["lookup"] == "ip" and payload["targets"] == 1
    (answer,) = payload["results"]
    assert answer["ioc"] == {"type": "ipv4", "value": "8.8.8.8"}
    assert answer["verdict"] == "malicious" and answer["tlp"] == "clear"
    nothing, answered = answer["sources"]
    assert answered == {
        "provider": "abuseipdb",
        "name": "AbuseIPDB",
        "status": "ok",
        "tlp": "clear",
        "data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 100},
    }
    assert nothing["status"] == "not_found" and nothing["data"] == {}
    assert "facts" not in json.dumps(payload)  # the standardised shape is not sent


async def test_a_block_expands_into_one_result_per_address(services: Services) -> None:
    """FR-IOC-06 holds for the tools too: `/lookup/ip` semantics, without a second code path."""
    payload = json.loads(
        (await build_mcp(services).call_tool("lookup_ip", {"value": "8.8.8.0/30"})).content[0].text  # type: ignore[union-attr]
    )
    assert payload["targets"] == 2
    assert [result["ioc"]["value"] for result in payload["results"]] == ["8.8.8.1", "8.8.8.2"]


async def test_the_query_tlp_is_passed_to_the_engine(services: Services) -> None:
    """A question labelled AMBER skips the sources that disclose it (architecture §9.2)."""
    server = build_mcp(services)
    answered = json.loads(
        (await server.call_tool("lookup_ip", {"value": "8.8.8.8", "tlp": "amber"})).content[0].text  # type: ignore[union-attr]
    )
    assert answered["results"][0]["verdict"] == "malicious"  # not a disclosing source


async def test_bad_input_is_a_tool_error_not_a_crash(services: Services) -> None:
    server = build_mcp(services)
    with pytest.raises(ToolError, match="Private, reserved"):
        await server.call_tool("lookup_ip", {"value": "10.0.0.1"})
    with pytest.raises(ToolError, match="does not accept ipv4"):
        await server.call_tool("lookup_domain", {"value": "8.8.8.8"})
    with pytest.raises(ToolError, match="unknown TLP label"):
        await server.call_tool("lookup_ip", {"value": "8.8.8.8", "tlp": "purple"})
    with pytest.raises(ToolError):
        await server.call_tool("lookup_nosuch", {"value": "8.8.8.8"})


async def test_the_endpoint_speaks_streamable_http_behind_the_token(services: Services) -> None:
    """FR-IF-09: `/mcp` answers MCP on the API app and needs `RAVN_API_TOKEN`."""
    app = create_app(services)
    transport = httpx.ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://ravn") as client,
    ):
        refused = await client.post(
            MCP_PATH, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"}
        )
        assert refused.status_code == 401
        assert refused.headers["www-authenticate"] == "Bearer"

        opened = await client.post(
            MCP_PATH,
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": INITIALIZE},
            headers=MCP_HEADERS,
        )
        assert opened.status_code == 200
        assert _answer(opened)["result"]["protocolVersion"]
        headers = {**MCP_HEADERS, "mcp-session-id": opened.headers["mcp-session-id"]}

        ready = await client.post(
            MCP_PATH,
            json={"jsonrpc": "2.0", "method": "notifications/initialized"},
            headers=headers,
        )
        assert ready.status_code == 202

        listed = await client.post(
            MCP_PATH, json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=headers
        )
        tools = _answer(listed)["result"]["tools"]
        assert {tool["name"] for tool in tools} == {"lookup_ip", "lookup_domain"}

        called = await client.post(
            MCP_PATH,
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "lookup_ip", "arguments": {"value": "8.8.8.8"}},
            },
            headers=headers,
        )
        answer = _answer(called)["result"]
        assert answer["isError"] is False
        assert json.loads(answer["content"][0]["text"])["lookup"] == "ip"
