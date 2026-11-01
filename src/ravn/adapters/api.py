"""REST API, health and metrics (FR-IF-03, NFR-OPS-03/04).

Callers authenticate with a bearer token; the token decides the team (teams.yaml
`match.api_token_env`). The API returns requester-only findings too, because the response
goes to the requester alone.
"""

# No `from __future__ import annotations` here: FastAPI must resolve the closure-local
# dependency annotations (Python 3.14 evaluates annotations lazily anyway).

from collections.abc import Callable
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field

from ravn import __version__
from ravn.core.access import Team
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

    def team_of(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    ) -> Team:
        team = services.policy.resolve_token(credentials.credentials) if credentials else None
        if team is None:
            raise HTTPException(
                status.HTTP_401_UNAUTHORIZED,
                "invalid or missing bearer token",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return team

    TeamDep = Annotated[Team, Depends(team_of)]

    def build_request(team: Team, task: str, tlp: str | None) -> RavnRequest:
        try:
            query_tlp = engine.query_tlp(team, tlp)
        except ValueError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc
        return RavnRequest(
            platform="api",
            user_id=f"token:{team.name}",
            team=team.name,
            task=task,
            query_tlp=query_tlp,
        )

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

    @app.get("/v1/tasks")
    async def list_tasks(team: TeamDep) -> list[TaskInfo]:
        return [
            TaskInfo(
                name=t.name,
                kind=t.kind,
                description=t.description,
                accepts=[a.value for a in t.accepts],
            )
            for t in engine.tasks_for(team)
        ]

    @app.post("/v1/tasks/{task}")
    async def run_task(task: str, body: TaskInput, team: TeamDep) -> TaskResult:
        request = build_request(team, task, body.tlp)
        try:
            return await engine.run(request, body.value)
        except TaskRefusedError as exc:
            raise HTTPException(status.HTTP_403_FORBIDDEN, exc.msgid.format(**exc.params)) from exc
        except IoCError as exc:
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_CONTENT, exc.msgid.format(**exc.params)
            ) from exc

    @app.post("/v1/extract")
    async def run_extract(body: ExtractInput, team: TeamDep) -> ExtractOutput:
        request = build_request(team, "extract", body.tlp)
        try:
            extract = await engine.extract(request, body.text)
        except TaskRefusedError as exc:
            raise HTTPException(status.HTTP_403_FORBIDDEN, exc.msgid) from exc
        return ExtractOutput(
            results=extract.results,
            skipped=extract.skipped,
            unsupported=[i.value for i in extract.unsupported],
        )

    @app.get("/v1/results/{result_id}/{fmt}")
    async def export(result_id: str, fmt: str, team: TeamDep) -> dict[str, Any]:
        if not engine.allowed(team, "export"):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "export is not available")
        result = await services.results.get(result_id, team=team.name)
        if result is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no such result for this team")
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
