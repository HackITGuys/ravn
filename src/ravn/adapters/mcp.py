"""MCP over Streamable HTTP: one streamed tool per lookup function.

ADR-0012, ADR-0019, FR-IF-09/10.

The tools come from the loaded lookup set, so a function an operator adds to
`RAVN_LOOKUPS_DIR` is a tool on the next start, with the name `lookup_<function>`. A call runs
the same engine as `POST /v1/lookup/{function}` (FR-IF-06) — same input parsing, CIDR expansion,
OPSEC check, caches, rate limits, timeouts and providers — and every lookup answer is cached and
stored like any other, but it is **never published to a subscriber**: only tasks publish
(ADR-0010), so an MCP answer never lands in a feed. `no_cache: true` bypasses the caches for
one call: nothing is read from them and nothing is written to them (FR-ENG-14).

The difference from the REST answer is the shape and the delivery (ADR-0019). While the
sources answer, each finding is streamed to the caller as a `notifications/progress`
notification whose message is one `AgentEvent` — the entry without `result_id` — so an agent
sees each source's answer the moment it arrives instead of waiting for the whole call. The
tool's final result is the **agent dataset** (`ravn.core.agent.agent_response_of`): the standard
IOC response's envelope with `entries` of `AgentEntry` objects — the same fields as the
standard entry, but with duplicated values removed and a `context` block per entry saying what
the source looked up and what its verdict and score mean. Generating prose and answers from
that data is the model's job, not Ravn's.

The endpoint is mounted at `/mcp` on the API app, so there is one process, one port and one
token (ADR-0006): a request without the bearer token is refused, exactly like a `/v1` call.

Scans and tasks are not tools. A scan is a task (ADR-0011) and a tool call is answered before
it returns, so both stay out until the MCP surface takes tasks on (ADR-0012).
"""

from __future__ import annotations

import hmac
from contextlib import suppress
from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.streamable_http_manager import StreamableHTTPASGIApp
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import Field
from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from ravn import __version__
from ravn.core.agent import agent_event_of, agent_response_of
from ravn.core.engine import LookupRefusedError, OnFinding
from ravn.core.lookups import LookupDef
from ravn.core.models import Finding
from ravn.core.models import Request as RavnRequest
from ravn.services import Services

MCP_PATH = "/mcp"

Indicator = Annotated[
    str,
    Field(
        min_length=1,
        max_length=2048,
        description=(
            "The indicator to look up: an address, a CIDR block or an address range, a domain, "
            "a URL, a file hash or a CVE. See the tool description for the types it accepts."
        ),
    ),
]
QueryTLP = Annotated[
    str | None,
    Field(
        description=(
            "OPSEC label of the question, not of the answer: clear, green (the default), amber, "
            "amber+strict or red. At amber or higher, sources that publish what they are asked "
            "are skipped."
        )
    ),
]
NoCache = Annotated[
    bool,
    Field(
        description=(
            "Bypass the caches for this call (default false): nothing is read from them and "
            "nothing is written to them, so the sources are asked again."
        )
    ),
]


async def _report(ctx: Context, progress: float, total: float, message: str) -> None:
    """Stream one progress notification; a no-op outside a request (a direct `call_tool`)."""
    with suppress(ValueError):  # no request context: nothing to stream to
        await ctx.report_progress(progress, total, message)


def build_mcp(services: Services) -> MCPServer:
    """An MCP server with one tool per loaded lookup function."""

    engine = services.engine
    server = MCPServer(
        name="ravn",
        version=__version__,
        instructions=(
            "Ravn enriches indicators with threat-intelligence sources. Every tool answers one "
            "question about one indicator. While the sources answer, each one is streamed as a "
            "progress notification carrying that source's entry; the tool's result is the full "
            "agent dataset: `entries` is a list with one object per source per indicator, each "
            "carrying the `service`, the `ioc` looked up, the result in `status`/`verdict`/"
            "`score`/`data`, the standard `error` object `{code, type, message}` on failure, "
            "and a `context` block explaining what the source looked up and what its verdict "
            "and score mean. Read the dataset as data; the answers and context you give the "
            "user are yours to write."
        ),
    )

    async def ask(
        definition: LookupDef,
        value: str,
        tlp: str | None,
        no_cache: bool,
        ctx: Context,
    ) -> dict[str, Any]:
        try:
            request = RavnRequest(
                lookup=definition.name,
                kind="lookup",
                query_tlp=engine.query_tlp(tlp),
                use_cache=not no_cache,
            )
            targets = engine.targets(definition, value)
            results = await engine.run_targets(
                request, targets, on_finding=_streamer(definition, len(targets), ctx)
            )
        except (LookupRefusedError, ValueError) as exc:
            raise ToolError(_caller_message(exc)) from exc
        return agent_response_of(results, engine.providers).model_dump(mode="json")

    def _streamer(definition: LookupDef, targets: int, ctx: Context) -> OnFinding:
        """The engine hook that streams each finding as it arrives (ADR-0019)."""
        total = max(1, targets * max(1, len(engine.lookup_refs(definition))))
        state = {"done": 0}

        async def on_finding(finding: Finding) -> None:
            state["done"] += 1
            event = agent_event_of(definition, finding, engine.providers)
            await _report(ctx, state["done"], total, event.model_dump_json())

        return on_finding

    def register(definition: LookupDef) -> None:
        async def tool(
            value: Indicator,
            tlp: QueryTLP = None,
            no_cache: NoCache = False,
            ctx: Context = None,  # type: ignore[assignment] # injected by the SDK
        ) -> dict[str, Any]:
            return await ask(definition, value, tlp, no_cache, ctx)

        accepts = ", ".join(item.value for item in definition.accepts)
        server.add_tool(
            tool,
            name=f"lookup_{definition.name}",
            description=(
                f"{definition.description.rstrip('.')}. Accepts: {accepts}. "
                "Each source's answer is streamed as a progress notification as it arrives; "
                "the result is the full dataset with one entry per source, each carrying a "
                "context block that explains what the source looked up and what its verdict "
                "and score mean."
            ),
        )

    for definition in services.lookups.lookups.values():
        register(definition)
    return server


def create_endpoint(server: MCPServer, expected_token: bytes | None) -> ASGIApp:
    """The ASGI app served at `MCP_PATH`, with the bearer token check in front of it.

    The SDK builds its session manager inside `streamable_http_app()`; that method's own
    Starlette wrapper routes one exact path and redirects a request for the bare mount point.
    The manager's handler is path-agnostic ASGI, so it is handed to the router directly and
    answers `POST`, `GET` and `DELETE` on `MCP_PATH` with no redirect.

    DNS-rebinding protection is off: it would admit only `localhost`, and Ravn binds
    `RAVN_API_HOST` behind a proxy and validates no `Host` header on its REST routes either.
    The bearer token is the boundary (ADR-0006).
    """
    server.streamable_http_app(
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False)
    )
    return _BearerAuth(StreamableHTTPASGIApp(server.session_manager), expected_token)


def _caller_message(exc: LookupRefusedError | ValueError) -> str:
    """The text a caller may read: the template with its parameters, never the internals."""
    message = getattr(exc, "message", str(exc))
    return message.format(**getattr(exc, "params", {}))


class _BearerAuth:
    """Refuse a request that does not carry `RAVN_API_TOKEN`, the way `/v1` does."""

    def __init__(self, app: ASGIApp, expected_token: bytes | None) -> None:
        self.app = app
        self.expected_token = expected_token

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":  # pragma: no cover - the route only sees HTTP
            await self.app(scope, receive, send)
            return
        given = _bearer_token(scope)
        if self.expected_token is None or not hmac.compare_digest(self.expected_token, given):
            await JSONResponse(
                {"detail": "invalid or missing bearer token"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )(scope, receive, send)
            return
        await self.app(scope, receive, send)


def _bearer_token(scope: Scope) -> bytes:
    """The credentials of an `Authorization: Bearer …` header, or empty bytes."""
    scheme, _, credentials = Headers(scope=scope).get("authorization", "").partition(" ")
    if scheme.lower() != "bearer":
        return b""
    return credentials.strip().encode()
