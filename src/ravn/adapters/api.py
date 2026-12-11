"""REST API: lookups, scans, tasks, exports, health and metrics (FR-IF-03, NFR-OPS-03/04).

Callers authenticate with the bearer token in RAVN_API_TOKEN. A valid token gives access to
everything (ADR-0006). Without a configured token, every /v1 call is refused. The provider
inventory needs the token too; /healthz, /readyz and /health do not, so a monitor can poll
them without credentials. None of them returns a secret value.

The surface has three parts, and the names are deliberate (ADR-0009):

- `/v1/lookup/{function}` answers one question about one indicator, synchronously
- `/v1/scan/{function}` does the same and may then submit the indicator for a new scan
- `/v1/tasks` starts a background job over a block of text and hands back its id
"""

# No `from __future__ import annotations` here: FastAPI must resolve the closure-local
# dependency annotations (Python 3.14 evaluates annotations lazily anyway).

import hmac
from collections.abc import Callable
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field

from ravn import __version__
from ravn.core.engine import LookupRefusedError
from ravn.core.ioc import IoCError, parse_ioc, parse_ip_targets
from ravn.core.jobs import Job, JobState, TaskEvent
from ravn.core.lookups import LookupDef, LookupKind, ProviderRef
from ravn.core.models import IP_TYPES, IoC, LookupResult
from ravn.core.models import Request as RavnRequest
from ravn.health import HealthReport, ProviderStatus, build_report, provider_statuses
from ravn.intel import misp, stix
from ravn.metrics import REGISTRY
from ravn.services import Services

_bearer = HTTPBearer(auto_error=False)

JobFilter = Literal["open", "all", "queued", "running", "finished", "failed"]


class LookupInput(BaseModel):
    value: str = Field(min_length=1, max_length=2048)
    """One indicator; `/lookup/ip` also takes a CIDR block or an `a-b` range."""
    tlp: str | None = None


class LookupOutput(BaseModel):
    lookup: str
    kind: LookupKind
    targets: int
    """How many indicators were looked up: 1, except for an expanded CIDR or range."""
    results: list[LookupResult]


class TaskInput(BaseModel):
    text: str = Field(min_length=1, max_length=20_000)
    """Indicators separated by commas, spaces, semicolons or newlines."""
    tlp: str | None = None
    subscribers: list[str] = []
    """Configured sinks to publish the finished task to (docs/configuration.md)."""


class JobSummary(BaseModel):
    id: str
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


class ProviderRefInfo(BaseModel):
    name: str
    params: dict[str, Any] = {}
    optional: bool = False


class VerdictInfo(BaseModel):
    strategy: Literal["worst", "weighted"]
    weights: dict[str, float] = {}


class FunctionInfo(BaseModel):
    name: str
    kind: LookupKind
    description: str
    accepts: list[str]


class FunctionDetail(FunctionInfo):
    """One function, with the fields its YAML file documents (docs/configuration.md)."""

    timeout_seconds: float | None = None
    verdict: VerdictInfo
    providers: list[ProviderRefInfo]
    submit: list[ProviderRefInfo] = []


def create_app(services: Services, *, readiness: Callable[[], bool] | None = None) -> FastAPI:
    app = FastAPI(
        title="Ravn", version=__version__, description="HackITGuys threat-intelligence enrichment"
    )
    engine = services.engine
    settings = services.settings
    api_token = settings.api_token
    expected = api_token.get_secret_value().encode() if api_token else None

    def authenticated(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    ) -> None:
        given = credentials.credentials.encode() if credentials else b""
        if expected is None or not hmac.compare_digest(expected, given):
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "invalid or missing bearer token",
                headers={"WWW-Authenticate": "Bearer"},
            )

    Auth = Depends(authenticated)

    def build_request(kind: LookupKind, function: str, tlp: str | None) -> RavnRequest:
        try:
            query_tlp = engine.query_tlp(tlp)
        except ValueError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
        return RavnRequest(lookup=function, kind=kind, query_tlp=query_tlp)

    def definition_or_404(kind: LookupKind, function: str) -> LookupDef:
        definition = services.lookups.get(kind, function)
        if definition is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"no such {kind} function")
        return definition

    def parse_targets(definition: LookupDef, raw: str) -> list[IoC]:
        """One indicator, or every address of a CIDR block / range (FR-IOC-06)."""
        try:
            if set(definition.accepts) & IP_TYPES:
                return parse_ip_targets(raw, settings.cidr_max_addresses)
            return [parse_ioc(raw, definition.accepts)]
        except IoCError as exc:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, exc.message.format(**exc.params)
            ) from exc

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

    if services.settings.metrics_enabled:

        @app.get("/metrics", include_in_schema=False)
        async def metrics() -> Response:
            return Response(generate_latest(REGISTRY), media_type=CONTENT_TYPE_LATEST)

    @app.get("/providers", dependencies=[Auth])
    async def list_providers() -> list[ProviderStatus]:
        return provider_statuses(services.settings, services.providers)

    @app.get("/health")
    async def health(response: Response) -> HealthReport:
        report = await build_report(
            providers=services.providers,
            checker=services.health,
            db=services.db,
            started_at=services.started_at,
        )
        if report.status == "failing":
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return report

    # --- the lookup and scan functions

    @app.get("/v1/lookups", dependencies=[Auth])
    async def list_functions() -> list[FunctionInfo]:
        return [
            FunctionInfo(
                name=definition.name,
                kind=definition.kind,
                description=definition.description,
                accepts=[a.value for a in definition.accepts],
            )
            for definition in services.lookups
        ]

    def detail(definition: LookupDef) -> FunctionDetail:
        def refs(items: list[ProviderRef]) -> list[ProviderRefInfo]:
            return [
                ProviderRefInfo(name=ref.name, params=ref.params, optional=ref.optional)
                for ref in items
            ]

        return FunctionDetail(
            name=definition.name,
            kind=definition.kind,
            description=definition.description,
            accepts=[a.value for a in definition.accepts],
            timeout_seconds=definition.timeout_seconds,
            verdict=VerdictInfo(
                strategy=definition.verdict.strategy, weights=definition.verdict.weights
            ),
            providers=refs(definition.providers),
            submit=refs(definition.submit),
        )

    @app.get("/v1/lookup/{function}", dependencies=[Auth])
    async def get_lookup(function: str) -> FunctionDetail:
        return detail(definition_or_404("lookup", function))

    @app.get("/v1/scan/{function}", dependencies=[Auth])
    async def get_scan(function: str) -> FunctionDetail:
        return detail(definition_or_404("scan", function))

    @app.post("/v1/lookup/{function}", dependencies=[Auth])
    async def run_lookup(function: str, body: LookupInput) -> LookupOutput:
        definition = definition_or_404("lookup", function)
        return await _run("lookup", definition, body)

    @app.post("/v1/scan/{function}", dependencies=[Auth])
    async def run_scan(function: str, body: LookupInput) -> LookupOutput:
        definition = definition_or_404("scan", function)
        return await _run("scan", definition, body)

    async def _run(kind: LookupKind, definition: LookupDef, body: LookupInput) -> LookupOutput:
        request = build_request(kind, definition.name, body.tlp)
        prepared = parse_targets(definition, body.value)
        try:
            results = await engine.run_targets(request, prepared)
        except LookupRefusedError as exc:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN, exc.message.format(**exc.params)
            ) from exc
        except IoCError as exc:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, exc.message.format(**exc.params)
            ) from exc
        return LookupOutput(
            lookup=definition.name, kind=kind, targets=len(results), results=results
        )

    # --- asynchronous tasks

    @app.post("/v1/tasks", dependencies=[Auth], status_code=status.HTTP_202_ACCEPTED)
    async def start_task(body: TaskInput) -> Job:
        """Start a background job and return its UUIDv4 at once (FR-ENG-07)."""
        unknown = services.publisher.unknown(body.subscribers)
        if unknown:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT,
                f"unknown subscriber(s): {', '.join(unknown)}",
            )
        try:
            query_tlp = engine.query_tlp(body.tlp)
        except ValueError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
        return services.runner.submit(body.text, query_tlp, body.subscribers)

    @app.get("/v1/tasks", dependencies=[Auth])
    async def list_tasks(state: Annotated[JobFilter, Query()] = "open") -> list[JobSummary]:
        """Every task still running by default; `?state=all` includes the finished ones."""
        jobs = await services.tasks.list(_states(state))
        return [
            JobSummary(
                id=job.id,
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
        """Replay the event log from `after`, waiting up to `wait` seconds for more.

        This is the subscriber's read side today; a WebSocket can stream the same log later.
        """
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

    # --- exports

    @app.get("/v1/results/{result_id}/{fmt}", dependencies=[Auth])
    async def export(result_id: str, fmt: str) -> dict[str, Any]:
        result = await services.results.get(result_id)
        if result is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such result")
        if fmt == "stix":
            return stix.export_bundle(result)
        if fmt == "misp":
            return misp.export_event(result)
        raise HTTPException(status.HTTP_404_NOT_FOUND, "format must be stix or misp")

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
