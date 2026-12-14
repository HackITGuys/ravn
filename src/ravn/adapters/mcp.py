"""MCP over Streamable HTTP: one tool per lookup function (ADR-0012, FR-IF-09).

The tools come from the loaded lookup set, so a function an operator adds to
`RAVN_LOOKUPS_DIR` is a tool on the next start, with the name `lookup_<function>`. A call runs
the same engine as `POST /v1/lookup/{function}` (FR-IF-06) and answers with the **standard IOC
response** (ADR-0013): the same `LookupResponse` the REST API returns, whose `entries` is a flat
list with one object per (service, indicator). Every entry carries what was looked up, the
result that service got, and — when the lookup failed — the standard error definition
`error: {code, type, message}`.

The endpoint is mounted at `/mcp` on the API app, so there is one process, one port and one
token (ADR-0006): a request without the bearer token is refused, exactly like a `/v1` call.

Scans and tasks are not tools. A scan is a task (ADR-0011) and a tool call is answered before
it returns, so both stay out until the MCP surface takes tasks on (ADR-0012).
"""

from __future__ import annotations

import hmac
from typing import Annotated, Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.streamable_http_manager import StreamableHTTPASGIApp
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import Field
from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from ravn import __version__
from ravn.core.engine import LookupRefusedError
from ravn.core.lookups import LookupDef
from ravn.core.models import Request as RavnRequest
from ravn.core.output import response_of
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


def build_mcp(services: Services) -> MCPServer:
    """An MCP server with one tool per loaded lookup function."""
    engine = services.engine
    server = MCPServer(
        name="ravn",
        version=__version__,
        instructions=(
            "Ravn enriches indicators with threat-intelligence sources. Every tool answers one "
            "question about one indicator and returns the standard IOC response: `entries` is a "
            "list with one object per source per indicator, each carrying the `service`, the "
            "`ioc` looked up, the result in `status`/`verdict`/`data`, and — on failure — the "
            "standard `error` object `{code, type, message}`."
        ),
    )

    async def ask(
        definition: LookupDef, value: str, tlp: str | None, no_cache: bool = False
    ) -> dict[str, Any]:
        try:
            request = RavnRequest(
                lookup=definition.name,
                kind="lookup",
                query_tlp=engine.query_tlp(tlp),
                use_cache=not no_cache,
            )
            results = await engine.run_targets(request, engine.targets(definition, value))
        except (LookupRefusedError, ValueError) as exc:
            raise ToolError(_caller_message(exc)) from exc
        return response_of(results).model_dump(mode="json")

    def register(definition: LookupDef) -> None:
        async def tool(
            value: Indicator, tlp: QueryTLP = None, no_cache: NoCache = False
        ) -> dict[str, Any]:
            return await ask(definition, value, tlp, no_cache)

        accepts = ", ".join(item.value for item in definition.accepts)
        server.add_tool(
            tool,
            name=f"lookup_{definition.name}",
            description=f"{definition.description.rstrip('.')}. Accepts: {accepts}.",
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
