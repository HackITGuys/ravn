"""REST API (FR-IF-03, NFR-OPS-03/04) and CLI (FR-IF-05, NFR-OPS-06)."""

from __future__ import annotations

import shutil
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, ClassVar

import httpx
import pytest
from click.testing import CliRunner

from ravn.adapters.api import create_app
from ravn.cli import main
from ravn.config import Settings
from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.providers.base import BaseProvider, fact
from ravn.services import Services, build_services

REPO = Path(__file__).resolve().parents[2]
TOKEN = "api-token-for-tests"


class _StubProvider(BaseProvider):
    name: ClassVar[str] = "abuseipdb"
    display_name: ClassVar[str] = "Stub"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4})

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        return self.finding(ioc, verdict=Verdict.MALICIOUS, facts=[fact("Score", "99")])


@pytest.fixture
def services(settings_factory: Callable[..., Settings]) -> Services:
    built = build_services(settings_factory(api_token=TOKEN), database=":memory:")
    stub = _StubProvider(built.settings, built.http)
    built.engine.providers = {"abuseipdb": stub}
    return built


def _client(app: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://ravn")


async def test_health_and_auth(services: Services) -> None:
    async with _client(create_app(services)) as client:
        assert (await client.get("/healthz")).json() == {"status": "ok"}
        assert (await client.get("/readyz")).status_code == 200
        assert (await client.get("/v1/tasks")).status_code == 401
        bad = await client.get("/v1/tasks", headers={"Authorization": "Bearer nope"})
        assert bad.status_code == 401
        ok = await client.get("/v1/tasks", headers={"Authorization": f"Bearer {TOKEN}"})
        names = {t["name"] for t in ok.json()}
        assert {"ip", "hash", "cve", "misp"} <= names  # every task, no filter
        assert (await client.get("/metrics")).status_code == 404  # off by default


async def test_run_task_and_export(services: Services) -> None:
    auth = {"Authorization": f"Bearer {TOKEN}"}
    async with _client(create_app(services)) as client:
        response = await client.post("/v1/tasks/ip", json={"value": "8.8.8.8"}, headers=auth)
        assert response.status_code == 200
        body = response.json()
        assert body["verdict"] == "malicious" and "team" not in body["request"]
        stix = await client.get(f"/v1/results/{body['id']}/stix", headers=auth)
        assert stix.status_code == 200 and stix.json()["type"] == "bundle"
        unknown = await client.post("/v1/tasks/nosuch", json={"value": "x"}, headers=auth)
        assert unknown.status_code == 403
        invalid = await client.post("/v1/tasks/ip", json={"value": "10.0.0.1"}, headers=auth)
        assert invalid.status_code == 422


async def test_api_without_a_token_refuses_every_call(
    settings_factory: Callable[..., Settings],
) -> None:
    """FR-ACC-08: without RAVN_API_TOKEN there is no API access at all (fail closed)."""
    built = build_services(settings_factory(), database=":memory:")
    try:
        async with _client(create_app(built)) as client:
            assert (await client.get("/healthz")).status_code == 200
            assert (await client.get("/v1/tasks")).status_code == 401
            response = await client.get("/v1/tasks", headers={"Authorization": "Bearer x"})
            assert response.status_code == 401
    finally:
        await built.aclose()


async def test_metrics_can_be_enabled(services: Services) -> None:
    services.settings.metrics_enabled = True
    async with _client(create_app(services)) as client:
        response = await client.get("/metrics")
    assert response.status_code == 200 and "ravn_task_runs_total" in response.text


def test_check_config_with_examples(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    shutil.copy(REPO / "config" / "feeds.example.yaml", tmp_path / "feeds.yaml")
    monkeypatch.setenv("RAVN_CONFIG_DIR", str(tmp_path))
    result = CliRunner().invoke(main, ["check-config"])
    assert result.exit_code == 0, result.output
    assert "7 tasks, 4 feeds" in result.output
    assert "RAVN_API_TOKEN is not set" in result.output
    monkeypatch.setenv("RAVN_API_TOKEN", TOKEN)
    result = CliRunner().invoke(main, ["check-config"])
    assert result.exit_code == 0 and "RAVN_API_TOKEN" not in result.output


def test_i18n_check_passes() -> None:
    result = CliRunner().invoke(main, ["i18n", "check"])
    assert result.exit_code == 0, result.output
