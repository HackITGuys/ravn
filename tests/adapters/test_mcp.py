"""MCP endpoint: one tool per lookup function, bearer-gated (src/ravn/adapters/mcp.py)."""

from __future__ import annotations

import asyncio

from ravn.adapters.mcp import MCP_PATH, _BearerAuth, build_mcp
from ravn.services import Services


async def test_one_tool_per_lookup_function(services: Services) -> None:
    server = build_mcp(services)
    tools = await server.list_tools()
    names = {t.name for t in tools}
    assert names == {
        "lookup_ip",
        "lookup_domain",
        "lookup_url",
        "lookup_hash",
        "lookup_vulnerability",
        "lookup_email",
        "lookup_asn",
        "lookup_phone",
    }


async def test_tool_runs_the_engine(services: Services) -> None:
    server = build_mcp(services)
    result = await server.call_tool("lookup_ip", {"value": "8.8.8.8"})
    payload = result[1] if isinstance(result, tuple) else result
    text = payload if isinstance(payload, str) else str(payload)
    assert "8.8.8.8" in text


async def test_simultaneous_queries_are_each_answered(services: Services) -> None:
    """ADR-0025: an LLM may send several tool calls at once; each is handled individually."""
    server = build_mcp(services)
    results = await asyncio.gather(
        server.call_tool("lookup_ip", {"value": "8.8.8.8"}),
        server.call_tool("lookup_domain", {"value": "example.com"}),
        server.call_tool("lookup_hash", {"value": "d41d8cd98f00b204e9800998ecf8427e"}),
    )
    texts = []
    for result in results:
        payload = result[1] if isinstance(result, tuple) else result
        texts.append(payload if isinstance(payload, str) else str(payload))
    assert any("8.8.8.8" in text for text in texts)
    assert any("example.com" in text for text in texts)
    assert any("d41d8cd98f00b204e9800998ecf8427e" in text for text in texts)


async def test_bearer_wrapper(services: Services) -> None:
    async def verify(token: str) -> bool:
        return token == "good"

    reached = False

    async def inner(scope: dict, receive: object, send: object) -> None:
        nonlocal reached
        reached = True

    app = _BearerAuth(inner, verify)  # type: ignore[arg-type]

    async def call(headers: list[tuple[bytes, bytes]]) -> list[dict]:
        scope = {"type": "http", "method": "POST", "path": MCP_PATH, "headers": headers}
        sent: list[dict] = []

        async def receive() -> dict:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message: dict) -> None:
            sent.append(message)

        await app(scope, receive, send)  # type: ignore[arg-type]
        return sent

    sent = await call([])
    assert sent[0]["status"] == 401 and not reached
    sent = await call([(b"authorization", b"Bearer wrong")])
    assert sent[0]["status"] == 401 and not reached
    await call([(b"authorization", b"Bearer good")])
    assert reached
