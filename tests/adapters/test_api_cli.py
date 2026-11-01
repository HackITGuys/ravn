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
def services(
    tmp_path: Path, settings_factory: Callable[..., Settings], monkeypatch: pytest.MonkeyPatch
) -> Services:
    config = tmp_path / "config"
    config.mkdir()
    (config / "teams.yaml").write_text(
        "teams:\n  - name: api\n    match: {api_token_env: RAVN_TOKEN_TEST}\n"
        "    tasks: [ip, export]\n    max_tlp: green\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("RAVN_TOKEN_TEST", TOKEN)
    built = build_services(settings_factory(config_dir=config), database=":memory:")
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
        assert [t["name"] for t in ok.json()] == ["ip"]
        assert (await client.get("/metrics")).status_code == 404  # off by default


async def test_run_task_and_export(services: Services) -> None:
    auth = {"Authorization": f"Bearer {TOKEN}"}
    async with _client(create_app(services)) as client:
        response = await client.post("/v1/tasks/ip", json={"value": "8.8.8.8"}, headers=auth)
        assert response.status_code == 200
        body = response.json()
        assert body["verdict"] == "malicious" and body["request"]["team"] == "api"
        stix = await client.get(f"/v1/results/{body['id']}/stix", headers=auth)
        assert stix.status_code == 200 and stix.json()["type"] == "bundle"
        refused = await client.post("/v1/tasks/hash", json={"value": "a" * 64}, headers=auth)
        assert refused.status_code == 403
        invalid = await client.post("/v1/tasks/ip", json={"value": "10.0.0.1"}, headers=auth)
        assert invalid.status_code == 422


async def test_metrics_can_be_enabled(services: Services) -> None:
    services.settings.metrics_enabled = True
    async with _client(create_app(services)) as client:
        response = await client.get("/metrics")
    assert response.status_code == 200 and "ravn_task_runs_total" in response.text


def test_check_config_with_examples(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    shutil.copy(REPO / "config" / "teams.example.yaml", tmp_path / "teams.yaml")
    shutil.copy(REPO / "config" / "feeds.example.yaml", tmp_path / "feeds.yaml")
    monkeypatch.setenv("RAVN_CONFIG_DIR", str(tmp_path))
    result = CliRunner().invoke(main, ["check-config"])
    assert result.exit_code == 0, result.output
    assert "7 tasks, 2 teams, 4 feeds" in result.output


def test_check_config_reports_unknown_team_tasks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "teams.yaml").write_text(
        "teams:\n  - name: x\n    match: {discord: {guild_ids: ['1']}}\n"
        "    tasks: [nosuch]\n    max_tlp: green\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("RAVN_CONFIG_DIR", str(tmp_path))
    result = CliRunner().invoke(main, ["check-config"])
    assert result.exit_code != 0 and "nosuch" in result.output


def test_i18n_check_passes() -> None:
    result = CliRunner().invoke(main, ["i18n", "check"])
    assert result.exit_code == 0, result.output
