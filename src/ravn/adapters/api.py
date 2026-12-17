"""REST API: lookups, tasks, callbacks, tokens, health and metrics (ADR-0022, ADR-0023).

Callers authenticate with a bearer token: the bootstrap `RAVN_API_TOKEN`, or any token created
through `/v1/tokens` (docs/api-tokens.md). A valid token gives access to everything (ADR-0006).
The token management endpoints themselves need the managed admin secret `RAVN_ADMIN_SECRET`.
`/healthz`, `/readyz` and `/health` need no token, so a monitor can poll them; none of them
returns a secret value.

Every call that wants the answer delivered registers a `callback_url`; Ravn converts the
registration into a shared secret (returned once) and POSTs the signed result when done
(ADR-0022, docs/bots.md).
"""

# No `from __future__ import annotations` here: FastAPI must resolve the closure-local
# dependency annotations (Python 3.14 evaluates annotations lazily anyway).

import asyncio
import hmac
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
from ravn.core.callbacks import CallbackError
from ravn.core.engine import LookupRefusedError
from ravn.core.events import TaskEvent
from ravn.core.ioc import IoCError
from ravn.core.jobs import Job, JobKind, JobState
from ravn.core.lookups import LookupDef
from ravn.core.models import Request as RavnRequest
from ravn.core.output import LookupResponse, response_of
from ravn.metrics import REGISTRY
from ravn.services import Services, health_report

_bearer = HTTPBearer(auto_error=False)

JobFilter = Literal["open", "all", "queued", "running", "finished", "failed"]


class LookupInput(BaseModel):
    value: str = Field(min_length=1, max_length=2048)
    """One indicator; `/lookup/ip` also takes a CIDR block or an `a-b` range."""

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


def create_app(services: Services, *, readiness: Callable[[], bool] | None = None) -> FastAPI:
    engine = services.engine
    settings = services.settings
    bootstrap = settings.api_token.get_secret_value() if settings.api_token else None
    admin = settings.admin_secret.get_secret_value() if settings.admin_secret else None

    # The MCP endpoint (ADR-0012) rides on this app: one process, one port, one token.
    mcp_server = build_mcp(services)

    async def _verify_bearer(token: str) -> bool:
        if bootstrap is not None and hmac.compare_digest(bootstrap, token):
            return True
        return await services.tokens.is_valid(token)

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

    def build_request(function: str) -> RavnRequest:
        return RavnRequest(lookup=function)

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

    def register_callback(callback_url: str | None, call_id: str) -> str | None:
        """Convert a callback registration into its shared secret (returned once)."""
        if callback_url is None:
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

    @app.post("/v1/lookup/{function}", dependencies=[Auth])
    async def run_lookup(function: str, body: LookupInput) -> LookupResponse:
        """Answer one question about one indicator, synchronously.

        When `callback_url` is set, the same answer is also POSTed there, signed with the
        returned `callback_secret` (ADR-0022)."""
        definition = definition_or_404(function)
        request = build_request(definition.name)
        try:
            targets = engine.targets(definition, body.value)
            results = await engine.run_targets(request, targets)
        except LookupRefusedError as exc:
            raise _refusal(exc) from exc
        except IoCError as exc:
            raise _invalid(exc) from exc
        secret = register_callback(body.callback_url, request.lookup)
        response = response_of(results, callback_secret=secret)
        if body.callback_url is not None and secret is not None:
            deliver_later(body.callback_url, secret, response.model_dump(mode="json"))
        return response

    # --- asynchronous tasks

    @app.post("/v1/tasks", dependencies=[Auth], status_code=status.HTTP_202_ACCEPTED)
    async def start_task(body: TaskInput) -> TaskAccepted:
        """Start a bulk task and return its UUIDv4 at once (FR-ENG-07).

        With `callback_url`, the finished task document is POSTed there, signed with the
        returned `callback_secret` (ADR-0022)."""
        job, secret = services.runner.create_task(body.text, body.callback_url)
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

    # --- stored results

    @app.get("/v1/results/{result_id}/json", dependencies=[Auth])
    async def get_result(result_id: str) -> LookupResponse:
        result = await services.results.get(result_id)
        if result is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such result")
        return response_of([result])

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
