"""REST API, health and metrics (FR-IF-03, NFR-OPS-03/04).

Callers authenticate with the bearer token in RAVN_API_TOKEN. A valid token gives access to
every task (ADR-0006). Without a configured token, every /v1 call is refused.
"""

# No `from __future__ import annotations` here: FastAPI must resolve the closure-local
# dependency annotations (Python 3.14 evaluates annotations lazily anyway).

import hmac
from collections.abc import Callable
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field

from ravn import __version__
from ravn.core.engine import TaskRefusedError
from ravn.core.ioc import IoCError
from ravn.core.models import Request as RavnRequest
from ravn.core.models import TaskResult
from ravn.intel import misp, stix
from ravn.metrics import REGISTRY
from ravn.services import Services

_bearer = HTTPBearer(auto_error=False)


class TaskInput(BaseModel):
    value: str = Field(min_length=1, max_length=2048)
    tlp: str | None = None


class ExtractInput(BaseModel):
    text: str = Field(min_length=1, max_length=20_000)
    tlp: str | None = None


class TaskInfo(BaseModel):
    name: str
    kind: str
    description: str
    accepts: list[str]


class ExtractOutput(BaseModel):
    results: list[TaskResult]
    skipped: int
    unsupported: list[str]


def create_app(services: Services, *, readiness: Callable[[], bool] | None = None) -> FastAPI:
    app = FastAPI(
        title="Ravn", version=__version__, description="HackITGuys threat-intelligence enrichment"
    )
    engine = services.engine
    api_token = services.settings.api_token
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

    def build_request(task: str, tlp: str | None) -> RavnRequest:
        try:
            query_tlp = engine.query_tlp(tlp)
        except ValueError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
        return RavnRequest(task=task, query_tlp=query_tlp)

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

    @app.get("/v1/tasks", dependencies=[Auth])
    async def list_tasks() -> list[TaskInfo]:
        return [
            TaskInfo(
                name=t.name,
                kind=t.kind,
                description=t.description,
                accepts=[a.value for a in t.accepts],
            )
            for t in engine.tasks.values()
        ]

    @app.post("/v1/tasks/{task}", dependencies=[Auth])
    async def run_task(task: str, body: TaskInput) -> TaskResult:
        request = build_request(task, body.tlp)
        try:
            return await engine.run(request, body.value)
        except TaskRefusedError as exc:
            raise HTTPException(
                status.HTTP_403_FORBIDDEN, exc.message.format(**exc.params)
            ) from exc
        except IoCError as exc:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, exc.message.format(**exc.params)
            ) from exc

    @app.post("/v1/extract", dependencies=[Auth])
    async def run_extract(body: ExtractInput) -> ExtractOutput:
        request = build_request("extract", body.tlp)
        extract = await engine.extract(request, body.text)
        return ExtractOutput(
            results=extract.results,
            skipped=extract.skipped,
            unsupported=[i.value for i in extract.unsupported],
        )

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
