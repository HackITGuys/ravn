"""REST API (FR-IF-03, NFR-OPS-03/04) and the configuration check used by CI."""

from __future__ import annotations

import shutil
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, ClassVar

import httpx
import pytest

from conftest import FakeRedis
from ravn.__main__ import _check
from ravn.adapters.api import create_app
from ravn.config import Settings
from ravn.core.jobs import JobState
from ravn.core.lookups import LookupDef, LookupSet
from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.health import HealthChecker, ProbeOutcome
from ravn.providers.base import BaseProvider, fact
from ravn.services import Services, build_services

REPO = Path(__file__).resolve().parents[2]
TOKEN = "api-token-for-tests"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


class _NotSeen(BaseProvider):
    name: ClassVar[str] = "known"
    display_name: ClassVar[str] = "Not seen"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.URL})

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        return self.not_found(ioc)


class _ScannerStub(BaseProvider):
    name: ClassVar[str] = "scanner"
    display_name: ClassVar[str] = "Scanner"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.URL})
    supports_submit: ClassVar[bool] = True

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        return self.not_found(ioc)

    async def submit(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        return self.finding(
            ioc, verdict=Verdict.SUSPICIOUS, facts=[fact("Scan ID", "0f8c0000-0000-4000-8000")]
        )


def _scan_functions() -> LookupSet:
    """One lookup and the scan that shares its name, so the scan path can be exercised."""
    url = LookupDef.model_validate(
        {
            "name": "url",
            "description": "url",
            "accepts": ["url"],
            "providers": [{"name": "known"}],
        }
    )
    scan = LookupDef.model_validate(
        {
            "name": "url",
            "kind": "scan",
            "description": "scan",
            "accepts": ["url"],
            "submit": [{"name": "scanner"}],
        }
    )
    return LookupSet(lookups={"url": url}, scans={"url": scan})


class _StubProvider(BaseProvider):
    name: ClassVar[str] = "abuseipdb"
    display_name: ClassVar[str] = "Stub"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4})

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        return self.finding(ioc, verdict=Verdict.MALICIOUS, facts=[fact("Score", "99")])


@pytest.fixture
def services(settings_factory: Callable[..., Settings], fake_redis: FakeRedis) -> Services:
    # Redis is wired in so the reply cache and the task event log (ADR-0015) both work.
    built = build_services(
        settings_factory(api_token=TOKEN, redis_url="redis://localhost:6379/0"),
        database=":memory:",
        redis_client=fake_redis,
    )
    built.engine.providers = {"abuseipdb": _StubProvider(built.settings, built.http)}
    return built


def _client(app: Any) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://ravn")


async def test_health_and_auth(services: Services) -> None:
    async with _client(create_app(services)) as client:
        assert (await client.get("/healthz")).json() == {"status": "ok"}
        assert (await client.get("/readyz")).status_code == 200
        assert (await client.get("/v1/lookups")).status_code == 401
        bad = await client.get("/v1/lookups", headers={"Authorization": "Bearer nope"})
        assert bad.status_code == 401
        ok = await client.get("/v1/lookups", headers=AUTH)
        names = {(item["kind"], item["name"]) for item in ok.json()}
        assert ("lookup", "ip") in names and ("scan", "url") in names
        assert ("lookup", "cve") not in names  # renamed to vulnerability
        assert (await client.get("/metrics")).status_code == 404  # off by default


async def test_run_a_lookup_and_export_it(services: Services) -> None:
    """FR-IF-03 / FR-OUT-07: one indicator in, the standard IOC response out, exportable by id."""
    async with _client(create_app(services)) as client:
        response = await client.post("/v1/lookup/ip", json={"value": "8.8.8.8"}, headers=AUTH)
        assert response.status_code == 200
        body = response.json()
        assert body["lookup"] == "ip" and body["kind"] == "lookup" and body["targets"] == 1
        # The per-indicator headline keeps the aggregate verdict and the query TLP, and no
        # caller context beyond that (ADR-0008).
        (result,) = body["results"]
        assert result["verdict"] == "malicious"
        assert set(result) == {
            "id",
            "ioc",
            "query_tlp",
            "verdict",
            "tlp",
            "started_at",
            "finished_at",
        }
        # The entries are the standard list of objects: one per (service, indicator), each
        # carrying what was looked up and the result that service got. Every declared source
        # answers, even a disabled one.
        entries = body["entries"]
        assert len(entries) == 11
        by_service = {entry["service"]: entry for entry in entries}
        entry = by_service["abuseipdb"]
        assert entry["service_name"] == "Stub"
        assert entry["lookup"] == "ip" and entry["kind"] == "lookup"
        assert entry["ioc"] == {"type": "ipv4", "value": "8.8.8.8", "original": "8.8.8.8"}
        assert entry["result_id"] == result["id"]
        assert entry["status"] == "ok" and entry["verdict"] == "malicious"
        assert entry["error"] is None
        # A source that is not built in this fixture is a standard error entry, not a gap.
        disabled = by_service["shodan"]
        assert disabled["status"] == "skipped"
        assert disabled["error"] == {
            "code": None,
            "type": "disabled",
            "message": "disabled by configuration",
        }
        # Retrieving the fetched data returns the same standard structure.
        fetched = await client.get(f"/v1/results/{result['id']}/json", headers=AUTH)
        assert fetched.status_code == 200 and fetched.json() == body
        stix = await client.get(f"/v1/results/{result['id']}/stix", headers=AUTH)
        assert stix.status_code == 200 and stix.json()["type"] == "bundle"
        misp = await client.get(f"/v1/results/{result['id']}/misp", headers=AUTH)
        assert misp.status_code == 200 and "Event" in misp.json()
        assert (await client.get("/v1/results/nope/stix", headers=AUTH)).status_code == 404
        assert (
            await client.get(f"/v1/results/{result['id']}/pdf", headers=AUTH)
        ).status_code == 404


async def test_no_cache_bypasses_the_reply_cache(services: Services, fake_redis: FakeRedis) -> None:
    """FR-ENG-14: `no_cache: true` on the function bypasses the reply cache, read and write."""
    calls: list[str] = []

    class _Counting(BaseProvider):
        name: ClassVar[str] = "abuseipdb"
        display_name: ClassVar[str] = "Stub"
        ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4})

        async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
            calls.append(ioc.value)
            return self.finding(ioc, verdict=Verdict.MALICIOUS, facts=[fact("Score", "99")])

    services.engine.providers = {"abuseipdb": _Counting(services.settings, services.http)}
    # services already has a reply cache over the shared fake_redis (see the fixture).

    def abuse_entry(response: httpx.Response) -> dict[str, Any]:
        (entry,) = [e for e in response.json()["entries"] if e["service"] == "abuseipdb"]
        return entry

    async with _client(create_app(services)) as client:
        first = await client.post("/v1/lookup/ip", json={"value": "8.8.8.8"}, headers=AUTH)
        second = await client.post("/v1/lookup/ip", json={"value": "8.8.8.8"}, headers=AUTH)
        third = await client.post(
            "/v1/lookup/ip", json={"value": "8.8.8.8", "no_cache": True}, headers=AUTH
        )

    assert first.status_code == second.status_code == third.status_code == 200
    assert calls == ["8.8.8.8", "8.8.8.8"]  # the second call was a cache hit, the third not
    assert not abuse_entry(first)["cached"]
    assert abuse_entry(second)["cached"]
    assert not abuse_entry(third)["cached"]


async def test_a_failed_source_is_a_standard_error_entry(services: Services) -> None:
    """FR-OUT-07: a failed lookup is an entry with the standard error {code, type, message}."""

    class _Forbidden(BaseProvider):
        name: ClassVar[str] = "broken"
        display_name: ClassVar[str] = "Broken"
        ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4})

        async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
            request = httpx.Request("GET", "https://broken.example/")
            raise httpx.HTTPStatusError(
                "forbidden", request=request, response=httpx.Response(403, request=request)
            )

    functions = LookupSet(
        lookups={
            "ip": LookupDef.model_validate(
                {
                    "name": "ip",
                    "description": "ip",
                    "accepts": ["ipv4"],
                    "providers": [{"name": "broken"}],
                }
            )
        },
        scans={},
    )
    services.lookups = functions
    services.engine.functions = functions
    services.runner.functions = functions
    services.engine.providers = {"broken": _Forbidden(services.settings, services.http)}
    async with _client(create_app(services)) as client:
        response = await client.post("/v1/lookup/ip", json={"value": "8.8.8.8"}, headers=AUTH)
        assert response.status_code == 200
        (entry,) = response.json()["entries"]
    assert entry["service"] == "broken" and entry["status"] == "error"
    assert entry["error"] == {
        "code": 403,
        "type": "http",
        "message": "access denied by the source",
    }
    assert entry["data"] == {}


async def test_an_unknown_function_is_a_404_and_bad_input_a_422(services: Services) -> None:
    async with _client(create_app(services)) as client:
        missing = await client.post("/v1/lookup/nosuch", json={"value": "x"}, headers=AUTH)
        assert missing.status_code == 404
        assert (await client.get("/v1/lookup/nosuch", headers=AUTH)).status_code == 404
        assert (await client.get("/v1/scan/hash", headers=AUTH)).status_code == 404
        private = await client.post("/v1/lookup/ip", json={"value": "10.0.0.1"}, headers=AUTH)
        assert private.status_code == 422
        wrong_tlp = await client.post(
            "/v1/lookup/ip", json={"value": "8.8.8.8", "tlp": "purple"}, headers=AUTH
        )
        assert wrong_tlp.status_code == 422


async def test_get_one_function_returns_its_documented_fields(services: Services) -> None:
    async with _client(create_app(services)) as client:
        assert (await client.get("/v1/lookup/ip")).status_code == 401
        body = (await client.get("/v1/lookup/ip", headers=AUTH)).json()
        assert body["name"] == "ip" and body["kind"] == "lookup"
        assert body["accepts"] == ["ipv4", "ipv6"]
        assert body["timeout_seconds"] == 30
        assert body["verdict"] == {"strategy": "worst", "weights": {}}
        assert body["providers"][0] == {"name": "local_intel", "params": {}, "optional": False}
        assert {
            "name": "abuseipdb",
            "params": {"max_age_days": 90},
            "optional": False,
        } in body["providers"]
        assert body["submit"] == []
        assert "source" not in body  # the file name is internal

        scan = (await client.get("/v1/scan/url", headers=AUTH)).json()
        assert scan["kind"] == "scan"
        assert scan["providers"] == []  # a scan inherits the lookup's sources
        assert [ref["name"] for ref in scan["submit"]] == ["urlscan", "virustotal"]


async def test_a_cidr_block_expands_up_to_the_configured_cap(services: Services) -> None:
    """FR-IOC-06: one request may cover several addresses, but never an unbounded number."""
    services.settings.cidr_max_addresses = 16
    async with _client(create_app(services)) as client:
        block = await client.post("/v1/lookup/ip", json={"value": "8.8.8.0/30"}, headers=AUTH)
        assert block.status_code == 200
        body = block.json()
        assert body["targets"] == 2  # /30 has two usable hosts
        assert [r["ioc"]["value"] for r in body["results"]] == ["8.8.8.1", "8.8.8.2"]

        span = await client.post("/v1/lookup/ip", json={"value": "8.8.8.1-8.8.8.3"}, headers=AUTH)
        assert span.status_code == 200 and span.json()["targets"] == 3

        services.settings.cidr_max_addresses = 2
        too_big = await client.post("/v1/lookup/ip", json={"value": "8.8.8.0/24"}, headers=AUTH)
        assert too_big.status_code == 422
        assert "at most 2" in too_big.json()["detail"]


async def test_a_scan_is_a_task_that_appears_in_the_task_list(services: Services) -> None:
    """ADR-0011: POST /v1/scan/{function} answers 202 with a UUIDv4 and is pollable."""
    functions = _scan_functions()
    services.lookups = functions
    services.engine.functions = functions
    services.runner.functions = functions
    services.engine.providers = {
        "known": _NotSeen(services.settings, services.http),
        "scanner": _ScannerStub(services.settings, services.http),
    }
    async with _client(create_app(services)) as client:
        started = await client.post(
            "/v1/scan/url", json={"value": "https://example.com/login"}, headers=AUTH
        )
        assert started.status_code == 202
        body = started.json()
        assert uuid.UUID(body["id"]).version == 4
        assert body["kind"] == "scan"
        assert len(body["targets"]) == 1
        assert uuid.UUID(body["targets"][0]["id"]).version == 4
        assert body["targets"][0]["lookup"] == "url"

        listed = await client.get("/v1/tasks", headers=AUTH)
        assert [(item["id"], item["kind"]) for item in listed.json()] == [(body["id"], "scan")]

        await services.runner.drain()
        finished = (await client.get(f"/v1/tasks/{body['id']}", headers=AUTH)).json()
        assert finished["state"] == "finished"
        result_id = finished["targets"][0]["result_id"]
        assert result_id

        events = (await client.get(f"/v1/tasks/{body['id']}/events", headers=AUTH)).json()
        assert events["events"][0]["payload"] == {"kind": "scan", "targets": 1}
        assert all(
            "target_id" in event["payload"]
            for event in events["events"]
            if event["kind"].startswith("target_")
        )
        assert (await client.get("/v1/tasks", headers=AUTH)).json() == []

        bundle = (await client.get(f"/v1/results/{result_id}/stix", headers=AUTH)).json()
        assert bundle["type"] == "bundle"


async def test_a_scan_validates_before_a_task_exists(services: Services) -> None:
    """A bad indicator or an unknown function never creates a task to poll."""
    async with _client(create_app(services)) as client:
        bad = await client.post("/v1/scan/url", json={"value": "not a url"}, headers=AUTH)
        assert bad.status_code == 422
        unknown = await client.post(
            "/v1/scan/nosuch", json={"value": "https://example.com"}, headers=AUTH
        )
        assert unknown.status_code == 404
        assert (await client.get("/v1/tasks", headers=AUTH)).json() == []


async def test_a_scan_is_refused_for_an_amber_query(services: Services) -> None:
    """ADR-0010: submitting a URL at AMBER or higher would leak the investigation."""
    async with _client(create_app(services)) as client:
        refused = await client.post(
            "/v1/scan/url",
            json={"value": "https://example.com/login", "tlp": "amber"},
            headers=AUTH,
        )
        assert refused.status_code == 403
        assert "AMBER" in refused.json()["detail"]


async def test_a_task_returns_a_uuid_and_can_be_followed(services: Services) -> None:
    """FR-ENG-07: the caller gets an id at once and polls the task while it runs."""
    app = create_app(services)
    async with _client(app) as client:
        response = await client.post("/v1/tasks", json={"text": "8.8.8.8, 1.1.1.1"}, headers=AUTH)
        assert response.status_code == 202
        started = response.json()
        assert uuid.UUID(started["id"]).version == 4  # UUIDv4, not the result's UUIDv7
        assert started["state"] in {"queued", "running"}
        assert [target["lookup"] for target in started["targets"]] == ["ip", "ip"]

        listed = await client.get("/v1/tasks", headers=AUTH)
        assert any(item["id"] == started["id"] for item in listed.json())

        await services.runner.drain()

        detail = await client.get(f"/v1/tasks/{started['id']}", headers=AUTH)
        assert detail.status_code == 200
        finished = detail.json()
        assert finished["state"] == JobState.FINISHED
        assert finished["counts"]["finished"] == 2
        assert all(target["result_id"] for target in finished["targets"])
        assert (await client.get("/v1/tasks", headers=AUTH)).json() == []  # nothing open
        everything = await client.get("/v1/tasks?state=all", headers=AUTH)
        assert [item["id"] for item in everything.json()] == [started["id"]]
        assert (await client.get("/v1/tasks/nope", headers=AUTH)).status_code == 404


async def test_task_events_replay_and_paginate(services: Services) -> None:
    async with _client(create_app(services)) as client:
        started = (await client.post("/v1/tasks", json={"text": "8.8.8.8"}, headers=AUTH)).json()
        await services.runner.drain()
        page = await client.get(f"/v1/tasks/{started['id']}/events", headers=AUTH)
        assert page.status_code == 200
        body = page.json()
        assert body["id"] == started["id"]
        assert body["events"][0]["kind"] == "queued" and body["events"][-1]["kind"] == "finished"
        assert body["next_seq"] == body["events"][-1]["seq"]
        after = await client.get(
            f"/v1/tasks/{started['id']}/events?after={body['next_seq']}", headers=AUTH
        )
        assert after.json()["events"] == []
        assert (await client.get("/v1/tasks/nope/events", headers=AUTH)).status_code == 404


async def test_a_task_rejects_an_unknown_subscriber(services: Services) -> None:
    async with _client(create_app(services)) as client:
        response = await client.post(
            "/v1/tasks", json={"text": "8.8.8.8", "subscribers": ["nope"]}, headers=AUTH
        )
        assert response.status_code == 422
        assert "nope" in response.json()["detail"]


async def test_providers_needs_the_token_and_lists_every_source(services: Services) -> None:
    """GET /providers is the inventory: every registry entry and how it stands."""
    async with _client(create_app(services)) as client:
        assert (await client.get("/providers")).status_code == 401
        response = await client.get("/providers", headers=AUTH)
        assert response.status_code == 200
        providers = {item["name"]: item for item in response.json()}
        assert len(providers) == 26
        assert providers["abuseipdb"]["state"] == "disabled"
        assert "RAVN_ABUSEIPDB_API_KEY" in providers["abuseipdb"]["reason"]
        assert {item["state"] for item in providers.values()} <= {"ready", "disabled"}
        assert providers["local_intel"]["state"] == "ready"
        assert providers["local_intel"]["tlp"] == "TLP:AMBER"
        assert providers["shodan"]["circuit"] == "closed"
        assert providers["shodan"]["last_call"] is None


async def test_health_is_open_and_reports_only_probes(services: Services) -> None:
    """NFR-OPS-03: the open health check carries program state and timings, not configuration."""

    async def probe(host: str, port: int, seconds: float) -> ProbeOutcome:
        return ProbeOutcome(reachable=True, latency_ms=4.0)

    services.health = HealthChecker(services.settings, services.providers, probe=probe)
    async with _client(create_app(services)) as client:
        before = await client.get("/health")  # no bearer token on purpose
        assert before.status_code == 200
        assert before.json()["status"] == "unknown"  # no probe has run yet

        await services.health.run_once()
        response = await client.get("/health")
        body = response.json()

    assert response.status_code == 200
    assert set(body) == {
        "status",
        "version",
        "started_at",
        "uptime_seconds",
        "database",
        "probes",
    }
    assert body["status"] == "ok"
    assert body["database"] == "ok"
    assert body["uptime_seconds"] >= 0
    assert body["probes"]["last_check"] is not None
    assert body["probes"]["endpoints"]
    for item in body["probes"]["endpoints"]:
        assert set(item) == {"endpoint", "status", "latency_ms", "checked_at"}
        assert item["status"] == "ok"
        assert item["latency_ms"] == 4.0
    # Nothing about the provider configuration may appear in an unauthenticated answer.
    assert "RAVN_" not in response.text
    assert "reason" not in body
    assert "providers" not in body
    assert "state" not in response.text
    assert "quota" not in response.text


async def test_providers_is_where_the_configuration_state_lives(services: Services) -> None:
    """The inventory that /health does not carry is still available behind the token."""
    async with _client(create_app(services)) as client:
        health = (await client.get("/health")).json()
        providers = (await client.get("/providers", headers=AUTH)).json()
    assert "providers" not in health
    assert {item["name"] for item in providers} >= {"abuseipdb", "local_intel", "misp"}


async def test_health_answers_503_when_the_database_is_unreachable(
    services: Services, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def broken(sql: str, *params: Any) -> Any:
        raise RuntimeError("database is gone")

    monkeypatch.setattr(services.db, "fetchone", broken)
    async with _client(create_app(services)) as client:
        response = await client.get("/health")
    assert response.status_code == 503
    assert response.json()["status"] == "failing"
    assert response.json()["database"] == "unavailable"


async def test_api_without_a_token_refuses_every_call(
    settings_factory: Callable[..., Settings],
) -> None:
    """FR-ACC-08: without RAVN_API_TOKEN there is no API access at all (fail closed)."""
    built = build_services(settings_factory(), database=":memory:")
    try:
        async with _client(create_app(built)) as client:
            assert (await client.get("/healthz")).status_code == 200
            assert (await client.get("/v1/lookups")).status_code == 401
            response = await client.get("/v1/lookups", headers={"Authorization": "Bearer x"})
            assert response.status_code == 401
    finally:
        await built.aclose()


async def test_metrics_can_be_enabled(services: Services) -> None:
    services.settings.metrics_enabled = True
    async with _client(create_app(services)) as client:
        response = await client.get("/metrics")
    assert response.status_code == 200 and "ravn_lookup_runs_total" in response.text


def test_check_validates_the_example_configuration(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """`ravn --check` is what CI runs against config/feeds.example.yaml."""
    shutil.copy(REPO / "config" / "feeds.example.yaml", tmp_path / "feeds.yaml")
    settings = Settings(config_dir=tmp_path, builtin_lookups_dir=REPO / "lookups")
    _check(settings)
    output = capsys.readouterr().out
    assert "6 lookup functions, 0 subscribers, 4 feeds" in output
    assert "RAVN_API_TOKEN is not set" in output

    _check(settings.model_copy(update={"api_token": TOKEN}))
    assert "RAVN_API_TOKEN" not in capsys.readouterr().out


def test_check_rejects_a_broken_function_file(tmp_path: Path) -> None:
    lookups = tmp_path / "lookups"
    lookups.mkdir()
    (lookups / "bad.yaml").write_text(
        "name: bad\nkind: lookup\ndescription: broken\naccepts: [ipv4]\n"
        "providers:\n  - name: no_such_provider\n",
        encoding="utf-8",
    )
    settings = Settings(config_dir=tmp_path, builtin_lookups_dir=lookups, lookups_dir=None)
    with pytest.raises(SystemExit) as exit_info:
        _check(settings)
    assert "no_such_provider" in str(exit_info.value)


def test_check_rejects_a_broken_subscriber_file(tmp_path: Path) -> None:
    shutil.copy(REPO / "config" / "feeds.example.yaml", tmp_path / "feeds.yaml")
    (tmp_path / "subscribers.yaml").write_text(
        "subscribers:\n  - {name: partner, kind: webhook, url: 'http://example.com/hook'}\n",
        encoding="utf-8",
    )
    settings = Settings(config_dir=tmp_path, builtin_lookups_dir=REPO / "lookups")
    with pytest.raises(SystemExit) as exit_info:
        _check(settings)
    assert "https://" in str(exit_info.value)


async def test_request_body_edges_are_422_not_500(services: Services) -> None:
    """FR-IF-03: a malformed body is a 422 with a reason, never a crash or a 500."""
    async with _client(create_app(services)) as client:
        post = client.post
        assert (await post("/v1/lookup/ip", json={}, headers=AUTH)).status_code == 422
        assert (await post("/v1/lookup/ip", json={"value": 123}, headers=AUTH)).status_code == 422
        assert (await post("/v1/lookup/ip", json={"value": ""}, headers=AUTH)).status_code == 422
        assert (
            await post("/v1/lookup/ip", json={"value": "x" * 2049}, headers=AUTH)
        ).status_code == 422
        assert (
            await post("/v1/lookup/ip", json={"value": "8.8.8.8", "tlp": 5}, headers=AUTH)
        ).status_code == 422
        assert (
            await post(
                "/v1/lookup/ip", json={"value": "8.8.8.8", "no_cache": "yes please"}, headers=AUTH
            )
        ).status_code == 422
        assert (await post("/v1/tasks", json={}, headers=AUTH)).status_code == 422
        assert (await post("/v1/tasks", json={"text": ""}, headers=AUTH)).status_code == 422
        assert (
            await post("/v1/tasks", json={"text": "x" * 20_001}, headers=AUTH)
        ).status_code == 422
        assert (await client.get("/v1/tasks?state=bogus", headers=AUTH)).status_code == 422
        assert (await client.get("/v1/tasks/abc/events?after=-1", headers=AUTH)).status_code == 422
        # The schema is served without a token; everything under /v1 still needs one.
        assert (await client.get("/openapi.json")).status_code == 200
        assert "/v1/lookup/{function}" in (await client.get("/openapi.json")).json()["paths"]


async def test_every_v1_route_refuses_a_wrong_token_the_same_way(services: Services) -> None:
    """FR-ACC-08: the token is compared in constant time; one rule for every /v1 route."""
    async with _client(create_app(services)) as client:
        wrong = {"Authorization": "Bearer " + TOKEN[:-1] + ("x" if TOKEN[-1] != "x" else "y")}
        for method, path in [
            ("GET", "/v1/lookups"),
            ("GET", "/v1/lookup/ip"),
            ("POST", "/v1/lookup/ip"),
            ("GET", "/v1/scan/url"),
            ("POST", "/v1/scan/url"),
            ("GET", "/v1/tasks"),
            ("POST", "/v1/tasks"),
            ("GET", "/v1/tasks/abc"),
            ("GET", "/v1/tasks/abc/events"),
            ("GET", "/v1/results/abc/json"),
            ("GET", "/providers"),
        ]:
            response = await client.request(
                method, path, headers=wrong, json={"value": "8.8.8.8", "text": "8.8.8.8"}
            )
            assert response.status_code == 401, (method, path)
            assert response.headers.get("www-authenticate") == "Bearer"


async def test_a_task_and_a_scan_carry_the_origin(services: Services) -> None:
    """ADR-0020: `origin` registers where a bot asked from (channel, thread, message); the
    finished task is published with it, so a response subscriber can answer inline."""
    functions = _scan_functions()
    services.lookups = functions
    services.engine.functions = functions
    services.runner.functions = functions
    services.engine.providers = {
        "known": _NotSeen(services.settings, services.http),
        "scanner": _ScannerStub(services.settings, services.http),
    }
    app = create_app(services)
    async with _client(app) as client:
        origin = {
            "platform": "teams",
            "channel_id": "19:conversation@thread.tacv2",
            "message_id": "1370000000000",
            "thread_id": "1369999999999",
        }
        started = await client.post(
            "/v1/tasks", json={"text": "8.8.8.8", "origin": origin}, headers=AUTH
        )
        assert started.status_code == 202
        assert started.json()["origin"] == {**origin}

        scanned = await client.post(
            "/v1/scan/url",
            json={"value": "https://example.com/login", "origin": origin},
            headers=AUTH,
        )
        assert scanned.status_code == 202
        assert scanned.json()["origin"]["platform"] == "teams"
        assert scanned.json()["origin"]["channel_id"] == origin["channel_id"]

        await services.runner.drain()
        finished = (await client.get(f"/v1/tasks/{started.json()['id']}", headers=AUTH)).json()
        assert finished["origin"]["message_id"] == "1370000000000"

        bad = await client.post(
            "/v1/tasks",
            json={"text": "8.8.8.8", "origin": {"platform": "myspace", "channel_id": "x"}},
            headers=AUTH,
        )
        assert bad.status_code == 422
