"""REST API: lookups, tasks, callbacks, tokens, health and metrics (ADR-0022, ADR-0023, ADR-0025).

Callers authenticate with a bearer token: the bootstrap `RAVN_API_TOKEN`, or any token created
through `/v1/tokens` (docs/api-tokens.md). A valid token gives access to everything (ADR-0006).
The token management endpoints themselves need the managed admin secret `RAVN_ADMIN_SECRET`.
`/healthz`, `/readyz` and `/health` need no token, so a monitor can poll them; none of them
returns a secret value.

Bots are fire-and-forget clients (ADR-0025, docs/bots.md): a call answers straight away, and
every call that wants the answer delivered registers a `callback_url`; Ravn converts the
registration into a shared secret (returned once) and POSTs the signed result when done —
for a task piece by piece per finished target and finally the whole task document (ADR-0022).
Individual lookups are cached per indicator; results are not stored by id anymore.

Bots additionally have a signed-credential surface (ADR-0026, PLAN-TOKENIZATION.md): the
owner issues bot bearer tokens (`ravn_bt_…`) and unique webhook URLs from
`POST /v1/bot/tokens` / `POST /v1/bot/webhooks` with the admin secret, each with a lifetime of
1-365 days or forever, signed with the central ML-DSA-65 (post-quantum) key (public half at the open
`GET /v1/bot/jwks`). Bots query through `/bot/lookup/{function}`, the per-type shortcuts
`/bot/ip` `/bot/domain` `/bot/url` `/bot/hash` `/bot/vulnerability`, `/bot/tasks`, or a webhook
capability URL `/bot/hook/<id>.<sig>`; signed bot tokens also work on `/v1` and `/mcp`.

Per-provider calls (ADR-0030): `POST /v1/provider/{provider}/lookup/{function}` and
`/bot/provider/{provider}/lookup/{function}` run one provider only (`GET /v1/providers`
lists them), and a CIDR block given to a function that accepts `cidr` is queried as one
whole range by default — `"explode": true` expands it into individual addresses.
"""

# No `from __future__ import annotations` here: FastAPI must resolve the closure-local
# dependency annotations (Python 3.14 evaluates annotations lazily anyway).

import asyncio
import hmac
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field
from starlette.routing import Route

from ravn import __version__
from ravn.adapters.mcp import MCP_PATH, build_mcp, create_endpoint
from ravn.core.botauth import (
    CredentialError,
    issue_token,
    validate_days,
    verify_token,
    verify_webhook,
    webhook_url,
)
from ravn.core.botcreds import BotCredentialStore
from ravn.core.callbacks import CallbackError
from ravn.core.engine import LookupRefusedError
from ravn.core.events import TaskEvent
from ravn.core.ioc import IoCError
from ravn.core.jobs import Job, JobKind, JobState
from ravn.core.keys import ALGORITHM
from ravn.core.lookups import LookupDef
from ravn.core.models import LookupResult
from ravn.core.models import Request as RavnRequest
from ravn.core.output import LookupResponse, response_of
from ravn.logging import get_logger
from ravn.metrics import REGISTRY
from ravn.services import Services, health_report

log = get_logger(__name__)

_bearer = HTTPBearer(auto_error=False)

JobFilter = Literal["open", "all", "queued", "running", "finished", "failed"]


class LookupInput(BaseModel):
    value: str = Field(min_length=1, max_length=2048)
    """One indicator; `/lookup/ip` also takes a CIDR block or an `a-b` range."""

    explode: bool = False
    """For a CIDR block on a function that accepts `cidr` (ADR-0030): false (default) queries
    the whole range in one call; true expands it into individual addresses (capped at
    RAVN_CIDR_MAX_ADDRESSES). Ignored for other values and functions."""

    callback_url: str | None = Field(default=None, max_length=2048)
    """https URL Ravn POSTs the signed answer to when the call is done (ADR-0022)."""


class TaskInput(BaseModel):
    text: str = Field(min_length=1, max_length=20_000)
    """Indicators separated by commas, spaces, semicolons or newlines."""

    callback_url: str | None = Field(default=None, max_length=2048)
    """https URL Ravn POSTs the signed, finished task document to (ADR-0022)."""


class TaskAccepted(Job):
    """The 202 answer of `POST /v1/tasks`: the job plus the callback shared secret, once."""

    callback_secret: str | None = None


class TokenCreate(BaseModel):
    description: str = Field(min_length=1, max_length=200)
    """What this token is for, e.g. "slack-bot". Shown in GET /v1/tokens and in the logs."""


class TokenCreated(BaseModel):
    access_key: str
    token: str
    """The bearer credential. Returned exactly once; only its SHA-256 is stored (ADR-0023)."""

    description: str
    created_at: datetime


class TokenInfoOut(BaseModel):
    access_key: str
    description: str
    created_at: datetime
    revoked_at: datetime | None
    last_used_at: datetime | None


class BotTokenCreate(BaseModel):
    description: str = Field(min_length=1, max_length=200)
    """What this bot token is for. Shown in GET /v1/bot/credentials and in the logs."""

    days: int | None = Field(default=None, ge=1, le=365)
    """Lifetime in days, 1-365; null (or omitted) means forever. 0 is rejected."""


class BotTokenCreated(BaseModel):
    access_key: str
    token: str
    """The signed bearer credential (`ravn_bt_…`). Returned exactly once; only its SHA-256 is
    stored (ADR-0026)."""

    description: str
    start_date: datetime
    expires_at: datetime | None
    """Null when the token never expires."""


class BotWebhookCreate(BaseModel):
    description: str = Field(min_length=1, max_length=200)
    days: int | None = Field(default=None, ge=1, le=365)
    """Lifetime in days, 1-365; null (or omitted) means forever. 0 is rejected."""


class BotWebhookCreated(BaseModel):
    webhook_id: str
    url: str
    """The unique capability URL `/bot/hook/<id>.<sig>` — returned exactly once; only the
    SHA-256 of its signature is stored (ADR-0026)."""

    description: str
    start_date: datetime
    expires_at: datetime | None


class BotCredentialOut(BaseModel):
    id: str
    kind: str
    description: str
    start_date: datetime
    expires_at: datetime | None
    revoked_at: datetime | None
    last_used_at: datetime | None


class HookInput(BaseModel):
    lookup: str = Field(min_length=1, max_length=32)
    """The lookup function that answers, e.g. ``ip``."""

    provider: str | None = Field(default=None, max_length=32)
    """Optional (ADR-0030): only this provider answers, e.g. ``shodan``."""

    explode: bool = False
    """For a CIDR block on a function that accepts `cidr`: true expands it into addresses."""

    value: str = Field(min_length=1, max_length=2048)
    callback_url: str | None = Field(default=None, max_length=2048)


class JobSummary(BaseModel):
    id: str
    kind: JobKind
    state: JobState
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    targets: int
    skipped: int
    counts: dict[str, int]


class EventPage(BaseModel):
    id: str
    events: list[TaskEvent]
    next_seq: int


class FunctionInfo(BaseModel):
    name: str
    description: str
    accepts: list[str]


class ProviderInfo(BaseModel):
    name: str
    description: str
    accepts: list[str]


def create_app(services: Services, *, readiness: Callable[[], bool] | None = None) -> FastAPI:
    engine = services.engine
    settings = services.settings
    bootstrap = settings.api_token.get_secret_value() if settings.api_token else None
    admin = settings.admin_secret.get_secret_value() if settings.admin_secret else None

    # The MCP endpoint (ADR-0012) rides on this app: one process, one port, one token.
    mcp_server = build_mcp(services)

    async def _verify_bearer(token: str) -> bool:
        """Bootstrap token, an ADR-0023 token, or a signed bot token (ADR-0026)."""
        if bootstrap is not None and hmac.compare_digest(bootstrap, token):
            return True
        if await services.tokens.is_valid(token):
            return True
        claims = verify_token(services.bot_keys, token)
        return claims is not None and await services.bot_credentials.is_active(claims.sub)

    mcp_endpoint = create_endpoint(mcp_server, _verify_bearer)

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        async with mcp_server.session_manager.run():
            yield

    app = FastAPI(
        title="Ravn",
        version=__version__,
        description="HackITGuys threat-intelligence API: lookups, tasks, callbacks and tokens",
        lifespan=lifespan,
    )
    # A route rather than a mount: a mount of `/mcp` would not match the bare path and would
    # answer 307 to `/mcp/`, which an MCP client should not have to follow on every call.
    app.router.routes.append(Route(MCP_PATH, endpoint=mcp_endpoint, include_in_schema=False))

    async def authenticated(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    ) -> None:
        given = credentials.credentials if credentials else ""
        if not given or not await _verify_bearer(given):
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "invalid or missing bearer token",
                headers={"WWW-Authenticate": "Bearer"},
            )

    async def admin_authenticated(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    ) -> None:
        """The token endpoints are guarded by the managed admin secret, fail closed (ADR-0023)."""
        given = credentials.credentials.encode() if credentials else b""
        if admin is None or not hmac.compare_digest(admin.encode(), given):
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "invalid or missing admin secret",
                headers={"WWW-Authenticate": "Bearer"},
            )

    Auth = Depends(authenticated)
    AdminAuth = Depends(admin_authenticated)

    async def bot_authenticated(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    ) -> None:
        """The `/bot/*` surface needs a signed bot token: valid signature, unexpired, and the
        credential not revoked (ADR-0026)."""
        given = credentials.credentials if credentials else ""
        claims = verify_token(services.bot_keys, given)
        if claims is None:
            log.notice("bot token rejected: bad signature or expired")
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "invalid or missing bot token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if not await services.bot_credentials.is_active(claims.sub):
            log.notice("bot token rejected: unknown or revoked", extra={"access_key": claims.sub})
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "invalid or missing bot token",
                headers={"WWW-Authenticate": "Bearer"},
            )

    BotAuth = Depends(bot_authenticated)

    def build_request(function: str, provider: str | None = None) -> RavnRequest:
        return RavnRequest(lookup=function, provider=provider)

    def _refusal(exc: LookupRefusedError) -> HTTPException:
        return HTTPException(status.HTTP_403_FORBIDDEN, exc.message.format(**exc.params))

    def _invalid(exc: IoCError) -> HTTPException:
        return HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, exc.message.format(**exc.params)
        )

    def definition_or_404(function: str) -> LookupDef:
        definition = services.lookups.get(function)
        if definition is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such lookup function")
        return definition

    def provider_infos() -> list[ProviderInfo]:
        return [
            ProviderInfo(
                name=definition.name,
                description=definition.description,
                accepts=[a.value for a in definition.accepts],
            )
            for definition in services.providers
        ]

    def register_callback(callback_url: str | None, call_id: str) -> str | None:
        """Convert a callback registration into its shared secret (returned once)."""
        if not callback_url:
            return None
        try:
            return services.callbacks.register(callback_url, call_id)
        except CallbackError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc

    _background: set[asyncio.Task[bool]] = set()

    def deliver_later(callback_url: str, secret: str, payload: dict[str, Any]) -> None:
        task = asyncio.create_task(
            services.callbacks.deliver(callback_url, secret, payload), name="callback"
        )
        _background.add(task)
        task.add_done_callback(_background.discard)

    @app.get("/healthz", include_in_schema=False)
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz", include_in_schema=False)
    async def readyz(response: Response) -> dict[str, str]:
        try:
            await services.db.fetchone("SELECT 1")
            ready = readiness() if readiness else True
        except Exception:
            ready = False
        if not ready:
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return {"status": "ready" if ready else "not ready"}

    if settings.metrics_enabled:

        @app.get("/metrics", include_in_schema=False)
        async def metrics() -> Response:
            return Response(generate_latest(REGISTRY), media_type=CONTENT_TYPE_LATEST)

    @app.get("/health")
    async def health(response: Response) -> dict[str, Any]:
        try:
            await services.db.fetchone("SELECT 1")
            db_ok = True
        except Exception:
            db_ok = False
        redis_ok: bool | None = None
        if services.redis_client is not None:
            try:
                redis_ok = bool(await services.redis_client.ping())
            except Exception:
                redis_ok = False
        report = health_report(services, db_ok, redis_ok)
        if report["status"] == "failing":
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return report

    # --- the lookup functions

    @app.get("/v1/lookups", dependencies=[Auth])
    async def list_functions() -> list[FunctionInfo]:
        return [
            FunctionInfo(
                name=definition.name,
                description=definition.description,
                accepts=[a.value for a in definition.accepts],
            )
            for definition in services.lookups
        ]

    @app.get("/v1/lookup/{function}", dependencies=[Auth])
    async def get_lookup(function: str) -> FunctionInfo:
        definition = definition_or_404(function)
        return FunctionInfo(
            name=definition.name,
            description=definition.description,
            accepts=[a.value for a in definition.accepts],
        )

    async def run_lookup_answer(
        function: str, body: LookupInput, *, provider: str | None = None
    ) -> LookupResponse:
        """Run one lookup function and build its answer; shared by `/v1/lookup/*`, `/bot/*`
        and the per-provider calls (ADR-0030). With `provider`, only that provider answers."""
        definition = definition_or_404(function)
        if provider is not None and services.providers.get(provider) is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such provider")
        request = build_request(definition.name, provider)
        try:
            if provider is None:
                targets = engine.targets(definition, body.value, explode=body.explode)
                results = await engine.run_targets(request, targets)
            else:
                results = await engine.run_provider(
                    request, provider, body.value, explode=body.explode
                )
        except LookupRefusedError as exc:
            raise _refusal(exc) from exc
        except IoCError as exc:
            raise _invalid(exc) from exc
        secret = register_callback(body.callback_url, request.lookup)
        response = response_of(results, callback_secret=secret)
        if body.callback_url and secret is not None:
            deliver_later(body.callback_url, secret, response.model_dump(mode="json"))
        return response

    @app.post("/v1/lookup/{function}", dependencies=[Auth])
    async def run_lookup(function: str, body: LookupInput) -> LookupResponse:
        """Answer one question about one indicator, synchronously.

        When `callback_url` is set, the same answer is also POSTed there, signed with the
        returned `callback_secret` (ADR-0022)."""
        return await run_lookup_answer(function, body)

    @app.get("/v1/providers", dependencies=[Auth])
    async def list_providers() -> list[ProviderInfo]:
        """Every loaded provider with the IoC types it answers (ADR-0028/0030); the
        per-provider calls are `POST /v1/provider/{provider}/lookup/{function}`."""
        return provider_infos()

    @app.post("/v1/provider/{provider}/lookup/{function}", dependencies=[Auth])
    async def run_provider_lookup(
        provider: str, function: str, body: LookupInput
    ) -> LookupResponse:
        """One provider answers one question (ADR-0030): e.g. only Shodan for an IP or a whole
        CIDR range, without running every provider the function fans out to. The answer is
        cached under the provider's own scope and the response carries `provider`."""
        return await run_lookup_answer(function, body, provider=provider)

    @app.get("/v1/results/{result_id}", dependencies=[Auth])
    async def get_result(result_id: str) -> LookupResult:
        """Retrieve one cached lookup result by its id (the `id` in `results[]` of a lookup
        answer). 404 when the id is unknown or the cache entry has expired."""
        result = await services.cache.get_by_id(result_id)
        if result is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such cached result")
        return result

    # --- asynchronous tasks

    @app.post("/v1/tasks", dependencies=[Auth], status_code=status.HTTP_202_ACCEPTED)
    async def start_task(body: TaskInput, response: Response) -> TaskAccepted | Job:
        """Start a bulk task. With `callback_url`: 202 with the UUIDv4 at once, and the finished
        task document is POSTed there, signed with the returned `callback_secret` (ADR-0022).

        Without `callback_url` (blank): the connection is held open and the finished task
        document is answered on the same session with 200 (ADR-0025)."""
        callback_url = body.callback_url or None
        job, secret = services.runner.create_task(body.text, callback_url)
        if callback_url is None:
            final = await services.runner.wait_terminal(job, settings.event_wait_max_seconds)
            response.status_code = status.HTTP_200_OK
            return final
        return TaskAccepted(**job.model_dump(), callback_secret=secret)

    @app.get("/v1/tasks", dependencies=[Auth])
    async def list_tasks(state: Annotated[JobFilter, Query()] = "open") -> list[JobSummary]:
        """Every task still running by default; `?state=all` includes the finished ones."""
        jobs = await services.tasks.recent(_states(state))
        return [
            JobSummary(
                id=job.id,
                kind=job.kind,
                state=job.state,
                created_at=job.created_at,
                started_at=job.started_at,
                finished_at=job.finished_at,
                targets=len(job.targets),
                skipped=job.skipped,
                counts=job.counts,
            )
            for job in jobs
        ]

    @app.get("/v1/tasks/{task_id}", dependencies=[Auth])
    async def get_task(task_id: str) -> Job:
        """The task as it stands: its state and what every lookup has produced so far."""
        job = await services.tasks.get(task_id)
        if job is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such task")
        return job

    @app.get("/v1/tasks/{task_id}/events", dependencies=[Auth])
    async def task_events(
        task_id: str,
        after: Annotated[int, Query(ge=0)] = 0,
        wait: Annotated[float, Query(ge=0)] = 0.0,
    ) -> EventPage:
        """Replay the event log from `after`, waiting up to `wait` seconds for more."""
        if await services.tasks.get(task_id) is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such task")
        events = await services.runner.events(
            task_id, after, min(wait, settings.event_wait_max_seconds)
        )
        return EventPage(
            id=task_id,
            events=events,
            next_seq=events[-1].seq if events else after,
        )

    # --- API token management (ADR-0023, docs/api-tokens.md)

    @app.post("/v1/tokens", dependencies=[AdminAuth], status_code=status.HTTP_201_CREATED)
    async def create_token(body: TokenCreate) -> TokenCreated:
        """Register a new API token with a description. The token is returned once."""
        access_key, token = await services.tokens.create(body.description)
        info = next(t for t in await services.tokens.list() if t.access_key == access_key)
        return TokenCreated(
            access_key=access_key,
            token=token,
            description=info.description,
            created_at=datetime.fromtimestamp(info.created_at, tz=UTC),
        )

    @app.get("/v1/tokens", dependencies=[AdminAuth])
    async def list_tokens() -> list[TokenInfoOut]:
        """Every registered access key with its description and timestamps. Never a token."""
        return [
            TokenInfoOut(
                access_key=t.access_key,
                description=t.description,
                created_at=datetime.fromtimestamp(t.created_at, tz=UTC),
                revoked_at=None
                if t.revoked_at is None
                else datetime.fromtimestamp(t.revoked_at, tz=UTC),
                last_used_at=None
                if t.last_used_at is None
                else datetime.fromtimestamp(t.last_used_at, tz=UTC),
            )
            for t in await services.tokens.list()
        ]

    @app.delete(
        "/v1/tokens/{access_key}", dependencies=[AdminAuth], status_code=status.HTTP_204_NO_CONTENT
    )
    async def revoke_token(access_key: str) -> Response:
        """Revoke one access key. Idempotent; unknown keys are a 404."""
        if not await services.tokens.revoke(access_key):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such access key")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    # --- signed bot credentials (ADR-0026, PLAN-TOKENIZATION.md)

    @app.get("/v1/bot/jwks")
    async def jwks() -> dict[str, Any]:
        """Open: the central post-quantum public key (ML-DSA-65, FIPS 204) in JWKS form, so
        bots and proxies can verify tokens. `kty` is the non-standard `PQ` because JWK has no
        ML-DSA registration yet; `x` is the base64url raw public key (ADR-0027)."""
        return {
            "keys": [
                {
                    "kty": "PQ",
                    "alg": ALGORITHM,
                    "use": "sig",
                    "kid": services.bot_keys.kid,
                    "x": services.bot_keys.public_jwk_x,
                }
            ]
        }

    @app.post("/v1/bot/tokens", dependencies=[AdminAuth], status_code=status.HTTP_201_CREATED)
    async def create_bot_token(body: BotTokenCreate) -> BotTokenCreated:
        """Issue a signed bot bearer token (admin secret). The token is returned once; its
        claims (start date + days, or forever) travel inside it, signed with the central key."""
        try:
            days = validate_days(body.days)
        except CredentialError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
        start = time.time()
        access_key = BotCredentialStore.new_id("token")
        token = issue_token(
            services.bot_keys, sub=access_key, description=body.description, days=days, now=start
        )
        cred = await services.bot_credentials.create(
            kind="token",
            description=body.description,
            days=days,
            credential=token,
            cred_id=access_key,
            start_date=start,
        )
        return BotTokenCreated(
            access_key=access_key,
            token=token,
            description=cred.description,
            start_date=datetime.fromtimestamp(cred.start_date, tz=UTC),
            expires_at=None
            if cred.expires_at is None
            else datetime.fromtimestamp(cred.expires_at, tz=UTC),
        )

    @app.post("/v1/bot/webhooks", dependencies=[AdminAuth], status_code=status.HTTP_201_CREATED)
    async def create_bot_webhook(body: BotWebhookCreate) -> BotWebhookCreated:
        """Issue a unique webhook capability URL (admin secret). The URL is returned once and
        is itself the credential: `/bot/hook/<id>.<sig>`, signature + embedded expiry."""
        try:
            days = validate_days(body.days)
        except CredentialError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
        start = time.time()
        webhook_id = BotCredentialStore.new_id("webhook")
        expires_at = None if days is None else start + days * 86400
        url = webhook_url(services.bot_keys, webhook_id, expires_at)
        sig = url.rsplit(".", 1)[1]
        cred = await services.bot_credentials.create(
            kind="webhook",
            description=body.description,
            days=days,
            credential=sig,
            cred_id=webhook_id,
            start_date=start,
        )
        return BotWebhookCreated(
            webhook_id=webhook_id,
            url=url,
            description=cred.description,
            start_date=datetime.fromtimestamp(cred.start_date, tz=UTC),
            expires_at=None
            if cred.expires_at is None
            else datetime.fromtimestamp(cred.expires_at, tz=UTC),
        )

    @app.get("/v1/bot/credentials", dependencies=[AdminAuth])
    async def list_bot_credentials() -> list[BotCredentialOut]:
        """Every bot credential with kind, description and timestamps — never a token or URL."""
        return [
            BotCredentialOut(
                id=c.id,
                kind=c.kind,
                description=c.description,
                start_date=datetime.fromtimestamp(c.start_date, tz=UTC),
                expires_at=None
                if c.expires_at is None
                else datetime.fromtimestamp(c.expires_at, tz=UTC),
                revoked_at=None
                if c.revoked_at is None
                else datetime.fromtimestamp(c.revoked_at, tz=UTC),
                last_used_at=None
                if c.last_used_at is None
                else datetime.fromtimestamp(c.last_used_at, tz=UTC),
            )
            for c in await services.bot_credentials.list()
        ]

    @app.delete(
        "/v1/bot/credentials/{cred_id}",
        dependencies=[AdminAuth],
        status_code=status.HTTP_204_NO_CONTENT,
    )
    async def revoke_bot_credential(cred_id: str) -> Response:
        """Revoke a bot token or webhook. Idempotent; unknown ids are a 404."""
        if not await services.bot_credentials.revoke(cred_id):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such credential")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    # --- the bot query surface (ADR-0026): same engine, cache and fire-and-forget semantics

    @app.get("/bot/lookups", dependencies=[BotAuth])
    async def bot_list_functions() -> list[FunctionInfo]:
        return [
            FunctionInfo(
                name=definition.name,
                description=definition.description,
                accepts=[a.value for a in definition.accepts],
            )
            for definition in services.lookups
        ]

    @app.post("/bot/lookup/{function}", dependencies=[BotAuth])
    async def bot_lookup(function: str, body: LookupInput) -> LookupResponse:
        """One question about one indicator for a bot, answered synchronously (ADR-0025/0026)."""
        return await run_lookup_answer(function, body)

    @app.get("/bot/providers", dependencies=[BotAuth])
    async def bot_list_providers() -> list[ProviderInfo]:
        """Every loaded provider with the IoC types it answers, for bots (ADR-0030)."""
        return provider_infos()

    @app.post("/bot/provider/{provider}/lookup/{function}", dependencies=[BotAuth])
    async def bot_provider_lookup(
        provider: str, function: str, body: LookupInput
    ) -> LookupResponse:
        """The per-provider call for bots (ADR-0030): `/bot/provider/shodan/lookup/ip` runs
        only Shodan, `/bot/provider/ipinfo/lookup/ip` only ipinfo, and so on."""
        return await run_lookup_answer(function, body, provider=provider)

    @app.post("/bot/tasks", dependencies=[BotAuth], status_code=status.HTTP_202_ACCEPTED)
    async def bot_start_task(body: TaskInput, response: Response) -> TaskAccepted | Job:
        """The bulk entry point for bots. With `callback_url`: 202 straight away, signed pieces
        plus the whole task document on the callback URL. Blank `callback_url`: the connection
        is held and the finished task document is answered on the same session (ADR-0025)."""
        return await start_task(body, response)

    @app.post("/bot/hook/{credential}")
    async def bot_hook(credential: str, body: HookInput) -> LookupResponse:
        """A webhook capability URL answers one question: the URL itself is the credential —
        `/bot/hook/<wh_id>.<sig>` — verified against the central public key, its embedded
        expiry and the revocation registry (ADR-0026). No bearer header needed."""
        wh_id, dot, sig = credential.partition(".")
        if not dot:
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "invalid webhook",
                headers={"WWW-Authenticate": "Bearer"},
            )
        cred = await services.bot_credentials.get(wh_id)
        if cred is None or cred.kind != "webhook":
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid webhook")
        if not verify_webhook(services.bot_keys, wh_id, sig, cred.expires_at):
            log.notice("bot webhook rejected: bad signature or expired", extra={"id": wh_id})
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid webhook")
        if not await services.bot_credentials.is_active(wh_id):
            log.notice("bot webhook rejected: revoked", extra={"id": wh_id})
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid webhook")
        log.notice("bot webhook used", extra={"id": wh_id})
        return await run_lookup_answer(
            body.lookup,
            LookupInput(value=body.value, callback_url=body.callback_url, explode=body.explode),
            provider=body.provider,
        )

    @app.get("/bot/results/{result_id}", dependencies=[BotAuth])
    async def bot_get_result(result_id: str) -> dict[str, Any]:
        """Retrieve one cached lookup result by id, for bots."""
        result = await services.cache.get_by_id(result_id)
        if result is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such cached result")
        return result.model_dump(mode="json")

    @app.post("/bot/{shortcut}", dependencies=[BotAuth])
    async def bot_lookup_shortcut(shortcut: str, body: LookupInput) -> LookupResponse:
        """Per-type shortcuts: `/bot/ip`, `/bot/domain`, `/bot/url`, `/bot/hash`,
        `/bot/vulnerability`, `/bot/email`, `/bot/asn`, `/bot/phone` — each maps to the
        lookup function of the same name. All accept `callback_url` like any `/bot` call."""
        if services.lookups.get(shortcut) is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such lookup function")
        return await run_lookup_answer(shortcut, body)

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Response:
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        return response

    return app


def _states(state: JobFilter) -> list[JobState]:
    match state:
        case "open":
            return [JobState.QUEUED, JobState.RUNNING]
        case "all":
            return list(JobState)
        case _:
            return [JobState(state)]
