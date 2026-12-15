"""End-to-end functional tests (run on their own with `uv run pytest tests/e2e`).

The real FastAPI app from `src/ravn/adapters/api.py` is booted in-process and driven
through httpx's ASGITransport — no sockets, no network. Provider HTTP is mocked with
respx on the global router (`@respx.mock`, never a separate router), and the shared
fixtures from `tests/conftest.py` wire settings, an in-memory database and a fake Redis
(NFR-MAINT-04).

Each test runs the full flow it names: health -> bearer auth -> lookup request ->
engine -> mocked provider responses -> aggregated result with the correct TLP label,
plus the negative paths (no/wrong token, invalid IoC, unknown function, unknown task).
"""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
import stix2

from conftest import FakeRedis
from ravn.adapters.api import create_app
from ravn.config import Settings
from ravn.core.models import IoCType, Verdict
from ravn.intel.store import StoredIndicator
from ravn.intel.tlp import TLP
from ravn.services import Services, build_services

REPO = Path(__file__).resolve().parents[2]
TOKEN = "e2e-test-token"
PROVIDER_KEY = "test-key"
AUTH = {"Authorization": f"Bearer {TOKEN}"}
IP = "8.8.8.8"  # a real public address: the API parser rejects documentation ranges by design


@pytest.fixture
async def services(
    settings_factory: Callable[..., Settings], fake_redis: FakeRedis
) -> AsyncIterator[Services]:
    """The real wiring from `build_services`: real lookups, real providers, fake Redis."""
    built = build_services(
        settings_factory(
            api_token=TOKEN,
            abuseipdb_api_key=PROVIDER_KEY,
            redis_url="redis://localhost:6379/0",  # reply cache + event log via FakeRedis
        ),
        database=":memory:",
        redis_client=fake_redis,
    )
    yield built
    await built.aclose()


def _client(services: Services) -> httpx.AsyncClient:
    app = create_app(services)  # the real FastAPI app, in-process
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://ravn")


@respx.mock
async def test_health_then_authenticated_lookup_then_aggregated_result_with_tlp(
    services: Services, fixture_json: Callable[[str, str], Any]
) -> None:
    """FR-IF-03 / FR-OUT-07 / FR-TLP-05: the whole flow in one pass.

    The indicator is seeded into the local intel store as TLP:RED, and AbuseIPDB
    (mocked) answers malicious at its default TLP:CLEAR: the result label must be RED.
    """
    await services.store.upsert_indicators(
        [
            StoredIndicator(
                feed="test-feed",
                ioc_type=IoCType.IPV4,
                value=IP,
                tlp=TLP.RED,
                verdict=Verdict.MALICIOUS,
                label="Known bad (synthesised test data)",
            )
        ]
    )
    route = respx.get(host="api.abuseipdb.com", path="/api/v2/check").mock(
        return_value=httpx.Response(200, json=fixture_json("abuseipdb", "malicious"))
    )

    async with _client(services) as client:
        # 1. health needs no token (NFR-OPS-03)
        assert (await client.get("/healthz")).json() == {"status": "ok"}
        assert (await client.get("/readyz")).status_code == 200
        health = await client.get("/health")
        assert health.status_code == 200
        assert health.json()["database"] == "ok" and health.json()["version"]

        # 2. every /v1 call needs the bearer token (FR-ACC-08)
        assert (await client.get("/v1/lookups")).status_code == 401
        assert (
            await client.get("/v1/lookups", headers={"Authorization": "Bearer wrong"})
        ).status_code == 401
        functions = (await client.get("/v1/lookups", headers=AUTH)).json()
        assert any(f["name"] == "ip" and f["kind"] == "lookup" for f in functions)
        assert any(f["name"] == "url" and f["kind"] == "scan" for f in functions)

        # 3. one lookup request through the real engine
        response = await client.post("/v1/lookup/ip", json={"value": IP}, headers=AUTH)
        assert response.status_code == 200
        body = response.json()
        assert body["lookup"] == "ip" and body["kind"] == "lookup" and body["targets"] == 1
        (result,) = body["results"]
        assert result["verdict"] == "malicious"  # worst of the ok findings
        assert result["tlp"] == "red"  # the most restrictive finding with data (FR-TLP-05)
        assert result["query_tlp"] == "green"  # RAVN_DEFAULT_QUERY_TLP
        assert uuid.UUID(result["id"]).version == 7

        entries = {entry["service"]: entry for entry in body["entries"]}
        abuse = entries["abuseipdb"]
        assert abuse["status"] == "ok" and abuse["verdict"] == "malicious"
        assert abuse["error"] is None and abuse["cached"] is False
        assert abuse["data"]["data"]["abuseConfidenceScore"] == 100
        assert abuse["result_id"] == result["id"]
        assert route.calls.last.request.headers["Key"] == PROVIDER_KEY
        local = entries["local_intel"]
        assert local["status"] == "ok" and local["tlp"] == "red"
        assert any(
            fact["label"] == "Seen in feed" and "test-feed" in fact["value"]
            for fact in local["facts"]
        )
        shodan = entries["shodan"]
        assert shodan["status"] == "skipped"
        assert shodan["error"]["type"] == "not_configured"
        assert "RAVN_SHODAN_API_KEY" in shodan["error"]["message"]
        assert PROVIDER_KEY not in response.text  # no secret ever appears in a response

        # 4. a repeat is served from the persistent reply cache; no_cache bypasses it
        repeat = await client.post("/v1/lookup/ip", json={"value": IP}, headers=AUTH)
        assert repeat.status_code == 200 and route.call_count == 1
        assert {e["service"]: e for e in repeat.json()["entries"]}["abuseipdb"]["cached"] is True
        bypassed = await client.post(
            "/v1/lookup/ip", json={"value": IP, "no_cache": True}, headers=AUTH
        )
        assert bypassed.status_code == 200 and route.call_count == 2

        # 5. the stored result is exportable by id in all three formats
        result_id = result["id"]
        fetched = await client.get(f"/v1/results/{result_id}/json", headers=AUTH)
        assert fetched.status_code == 200 and fetched.json() == body
        stix = await client.get(f"/v1/results/{result_id}/stix", headers=AUTH)
        assert stix.status_code == 200
        assert stix2.parse(stix.text, allow_custom=True).type == "bundle"  # validates (FR-INT-02)
        markings = [o for o in stix.json()["objects"] if o["type"] == "marking-definition"]
        # the TLP 2.0 RED marking-definition id carries the label into the export (FR-TLP-06)
        assert any(m["id"].endswith("e828b379-4e03-4974-9ac4-e53a884c97c1") for m in markings)
        misp = await client.get(f"/v1/results/{result_id}/misp", headers=AUTH)
        assert misp.status_code == 200
        assert any(tag["name"] == "tlp:red" for tag in misp.json()["Event"]["Tag"])
        assert (await client.get("/v1/results/nope/json", headers=AUTH)).status_code == 404
        assert (await client.get(f"/v1/results/{result_id}/pdf", headers=AUTH)).status_code == 404


@respx.mock
async def test_negative_paths(services: Services, fixture_json: Callable[[str, str], Any]) -> None:
    """Negative paths: wrong token 401, invalid IoC 422, unknown function/task 404, scan 403."""
    abuse_route = respx.get(host="api.abuseipdb.com", path="/api/v2/check").mock(
        return_value=httpx.Response(200, json=fixture_json("abuseipdb", "malicious"))
    )
    urlscan_submit = respx.post("https://urlscan.io/api/v1/scan").mock(
        return_value=httpx.Response(200, json={})
    )

    async with _client(services) as client:
        # invalid indicators are a 422 with a reason, and no source is called
        for body in (
            {"value": "10.0.0.1"},  # private address (FR-IOC-03)
            {"value": "hxxp://10[.]0[.]0[.]1/x"},  # refanged, still private
            {"value": "not an indicator"},
            {"value": ""},
            {"value": "x" * 2049},
            {"value": IP, "tlp": "purple"},  # unknown TLP label
        ):
            response = await client.post("/v1/lookup/ip", json=body, headers=AUTH)
            assert response.status_code == 422, body
            assert response.json()["detail"]
        # unknown function and unknown task are 404
        assert (
            await client.post("/v1/lookup/nosuch", json={"value": "8.8.8.8"}, headers=AUTH)
        ).status_code == 404
        assert (await client.get("/v1/tasks/nope", headers=AUTH)).status_code == 404
        assert (await client.get("/v1/tasks/nope/events", headers=AUTH)).status_code == 404
        # a scan at TLP:AMBER is refused before any source is called (FR-TLP-08)
        refused = await client.post(
            "/v1/scan/url", json={"value": "http://example.com/x", "tlp": "amber"}, headers=AUTH
        )
        assert refused.status_code == 403 and "AMBER" in refused.json()["detail"]
        # an unknown subscriber is a 422 before any task exists
        assert (
            await client.post("/v1/tasks", json={"text": IP, "subscribers": ["nope"]}, headers=AUTH)
        ).status_code == 422
        assert not abuse_route.called and not urlscan_submit.called


@respx.mock
async def test_a_bulk_task_runs_in_the_background_and_publishes_its_events(
    services: Services, fixture_json: Callable[[str, str], Any]
) -> None:
    """FR-ENG-07/11: POST /v1/tasks answers 202 with a UUIDv4 at once; polling shows the work."""
    route = respx.get(host="api.abuseipdb.com", path="/api/v2/check").mock(
        return_value=httpx.Response(200, json=fixture_json("abuseipdb", "malicious"))
    )

    async with _client(services) as client:
        started = await client.post("/v1/tasks", json={"text": f"{IP}, 1.1.1.1"}, headers=AUTH)
        assert started.status_code == 202
        task = started.json()
        assert uuid.UUID(task["id"]).version == 4  # the task is a UUIDv4 (FR-ENG-13)
        assert task["kind"] == "bulk"
        assert {t["lookup"] for t in task["targets"]} == {"ip"}
        assert any(
            item["id"] == task["id"]
            for item in (await client.get("/v1/tasks", headers=AUTH)).json()
        )

        await services.runner.drain()  # let the background job finish

        detail = (await client.get(f"/v1/tasks/{task['id']}", headers=AUTH)).json()
        assert detail["state"] == "finished"
        assert detail["counts"]["finished"] == 2 and detail["skipped"] == 0
        assert all(uuid.UUID(t["id"]).version == 4 for t in detail["targets"])
        assert all(t["result_id"] for t in detail["targets"])

        events = (await client.get(f"/v1/tasks/{task['id']}/events", headers=AUTH)).json()
        kinds = [event["kind"] for event in events["events"]]
        assert kinds[0] == "queued" and kinds[-1] == "finished"
        assert {"started", "target_started", "target_finished"} <= set(kinds)

        # every target's result is stored and exportable, and the source was really called
        for target in detail["targets"]:
            result = await client.get(f"/v1/results/{target['result_id']}/json", headers=AUTH)
            assert result.status_code == 200
            assert result.json()["targets"] == 1
            assert result.json()["results"][0]["verdict"] == "malicious"
        assert route.call_count == 2  # one call per distinct address


async def test_providers_inventory_needs_the_token_and_hides_secrets(
    services: Services,
) -> None:
    """FR-IF-07: GET /providers lists every source with its state and never a credential."""
    async with _client(services) as client:
        assert (await client.get("/providers")).status_code == 401
        response = await client.get("/providers", headers=AUTH)
        assert response.status_code == 200
        by_name = {p["name"]: p for p in response.json()}
        assert by_name["abuseipdb"]["state"] == "ready"
        assert by_name["shodan"]["state"] == "disabled"
        assert "RAVN_SHODAN_API_KEY" in by_name["shodan"]["reason"]
        assert by_name["local_intel"]["state"] == "ready"
        assert PROVIDER_KEY not in response.text


async def test_without_a_configured_token_the_api_refuses_every_v1_call(
    settings_factory: Callable[..., Settings],
) -> None:
    """FR-ACC-08: unset RAVN_API_TOKEN -> fail closed on every /v1 route, health stays open."""
    built = build_services(settings_factory(), database=":memory:")
    try:
        async with _client(built) as client:
            assert (await client.get("/healthz")).status_code == 200
            assert (await client.get("/health")).status_code == 200
            for method, path in [
                ("GET", "/v1/lookups"),
                ("GET", "/v1/lookup/ip"),
                ("POST", "/v1/lookup/ip"),
                ("POST", "/v1/scan/url"),
                ("GET", "/v1/tasks"),
                ("POST", "/v1/tasks"),
                ("GET", "/v1/tasks/x"),
                ("GET", "/v1/tasks/x/events"),
                ("GET", "/v1/results/x/json"),
                ("GET", "/providers"),
            ]:
                response = await client.request(
                    method, path, json={"value": "8.8.8.8", "text": "8.8.8.8"}
                )
                assert response.status_code == 401, (method, path)
    finally:
        await built.aclose()
