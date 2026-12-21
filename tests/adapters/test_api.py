"""The REST API: auth, lookups, tasks, callbacks, tokens (src/ravn/adapters/api.py)."""

from __future__ import annotations

import asyncio
from collections.abc import Iterator

import httpx
import pytest
import respx
from starlette.testclient import TestClient

from ravn.adapters.api import create_app
from ravn.core import callbacks as cb
from ravn.core.callbacks import verify_signature
from ravn.services import Services, build_services

ADMIN = {"Authorization": "Bearer test-admin"}
TOKEN = {"Authorization": "Bearer test-token"}


@pytest.fixture
def client(services: Services) -> Iterator[TestClient]:
    with TestClient(create_app(services)) as c:
        yield c


def test_health_endpoints_are_open(client: TestClient) -> None:
    assert client.get("/healthz").status_code == 200
    assert client.get("/readyz").status_code == 200
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["event_log"] == "redis"  # the fixture wires FakeRedis


def test_v1_requires_a_bearer_token(client: TestClient) -> None:
    assert client.get("/v1/lookups").status_code == 401
    assert client.get("/v1/lookups", headers=TOKEN).status_code == 200
    assert client.get("/v1/lookups", headers={"Authorization": "Bearer wrong"}).status_code == 401


def test_list_and_get_lookup_functions(client: TestClient) -> None:
    names = {f["name"] for f in client.get("/v1/lookups", headers=TOKEN).json()}
    assert names == {"ip", "domain", "url", "hash", "vulnerability", "email", "asn", "phone"}
    detail = client.get("/v1/lookup/ip", headers=TOKEN).json()
    assert detail["accepts"] == ["ipv4", "ipv6", "cidr"]
    assert client.get("/v1/lookup/nope", headers=TOKEN).status_code == 404


def test_providers_are_listed(client: TestClient) -> None:
    assert client.get("/v1/providers").status_code == 401
    response = client.get("/v1/providers", headers=TOKEN)
    assert response.status_code == 200
    by_name = {p["name"]: p for p in response.json()}
    assert {"shodan", "criminalip", "ipinfo", "virustotal"} <= set(by_name)
    assert "cidr" in by_name["ipinfo"]["accepts"]
    assert "cidr" in by_name["shodan"]["accepts"]
    assert "cidr" not in by_name["abuseipdb"]["accepts"]


def test_per_provider_lookup_runs_only_that_provider(client: TestClient) -> None:
    response = client.post(
        "/v1/provider/shodan/lookup/ip", headers=TOKEN, json={"value": "8.8.8.8"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["provider"] == "shodan"
    assert body["lookup"] == "ip"
    assert [e["provider"] for e in body["entries"]] == ["shodan"]
    # unknown provider / function
    assert (
        client.post(
            "/v1/provider/nope/lookup/ip", headers=TOKEN, json={"value": "8.8.8.8"}
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/v1/provider/shodan/lookup/nope", headers=TOKEN, json={"value": "8.8.8.8"}
        ).status_code
        == 404
    )
    # the provider does not answer this type
    response = client.post(
        "/v1/provider/abuseipdb/lookup/domain", headers=TOKEN, json={"value": "example.com"}
    )
    assert response.status_code == 403
    # needs a token like any /v1 call
    assert (
        client.post("/v1/provider/shodan/lookup/ip", json={"value": "8.8.8.8"}).status_code == 401
    )


def test_cidr_is_queried_whole_by_default_and_exploded_on_request(client: TestClient) -> None:
    """ADR-0030: whole range in one call by default; explode:true expands to addresses."""
    body = client.post("/v1/lookup/ip", headers=TOKEN, json={"value": "8.8.8.0/30"}).json()
    assert body["targets"] == 1
    assert body["results"][0]["ioc"]["type"] == "cidr"
    assert body["results"][0]["ioc"]["value"] == "8.8.8.0/30"
    assert body["provider"] is None
    # only the CIDR-capable providers are queried; the rest are skipped
    assert {e["provider"] for e in body["entries"]} == {"shodan", "criminalip", "ipinfo"}
    body = client.post(
        "/v1/lookup/ip", headers=TOKEN, json={"value": "8.8.8.0/30", "explode": True}
    ).json()
    assert body["targets"] == 2
    assert {r["ioc"]["value"] for r in body["results"]} == {"8.8.8.1", "8.8.8.2"}
    # a whole range has no size cap, but a private one is still refused
    assert (
        client.post("/v1/lookup/ip", headers=TOKEN, json={"value": "8.0.0.0/8"}).json()["targets"]
        == 1
    )
    assert (
        client.post("/v1/lookup/ip", headers=TOKEN, json={"value": "10.0.0.0/8"}).status_code == 422
    )
    # per-provider whole-range call; a provider without CIDR support is refused whole...
    body = client.post(
        "/v1/provider/criminalip/lookup/ip", headers=TOKEN, json={"value": "8.8.8.0/24"}
    ).json()
    assert body["provider"] == "criminalip" and body["targets"] == 1
    assert body["results"][0]["ioc"]["type"] == "cidr"
    assert (
        client.post(
            "/v1/provider/abuseipdb/lookup/ip", headers=TOKEN, json={"value": "8.8.8.0/24"}
        ).status_code
        == 403
    )
    # ...but answers when exploded
    response = client.post(
        "/v1/provider/abuseipdb/lookup/ip",
        headers=TOKEN,
        json={"value": "8.8.8.0/30", "explode": True},
    )
    assert response.status_code == 200 and response.json()["targets"] == 2


def test_lookup_runs_and_is_cached(client: TestClient) -> None:
    response = client.post("/v1/lookup/ip", headers=TOKEN, json={"value": "8.8.8.8"})
    assert response.status_code == 200
    body = response.json()
    assert body["targets"] == 1
    assert body["results"][0]["ioc"]["value"] == "8.8.8.8"
    assert body["results"][0]["verdict"] == "unknown"
    # the enriched answer: one entry per provider accepting ipv4 (none have keys set here)
    by_provider = {e["provider"]: e for e in body["entries"]}
    assert "example" in by_provider and "virustotal" in by_provider
    assert by_provider["example"]["status"] == "not_configured"
    # the entry names the missing env var but never carries a key value
    assert "RAVN_PROVIDER_EXAMPLE_API_KEY=" not in str(body["entries"])
    assert body["callback_secret"] is None
    # a repeat question is answered from the lookup cache: same result id
    again = client.post("/v1/lookup/ip", headers=TOKEN, json={"value": "8.8.8.8"}).json()
    assert again["results"][0]["id"] == body["results"][0]["id"]
    # the cached result is retrievable by its id
    got = client.get(f"/v1/results/{body['results'][0]['id']}", headers=TOKEN)
    assert got.status_code == 200
    assert got.json()["id"] == body["results"][0]["id"]
    # an unknown id is a 404
    assert client.get("/v1/results/does-not-exist", headers=TOKEN).status_code == 404
    assert client.post("/v1/lookup/ip", headers=TOKEN, json={"value": "nope"}).status_code == 422


def test_lookup_with_callback_returns_secret_and_delivers(
    client: TestClient, services: Services, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cb, "_RETRY_DELAY_SECONDS", 0)
    with respx.mock:
        route = respx.post("https://bot.example.com/hook").mock(return_value=httpx.Response(200))
        response = client.post(
            "/v1/lookup/domain",
            headers=TOKEN,
            json={"value": "example.com", "callback_url": "https://bot.example.com/hook"},
        )
        assert response.status_code == 200
        secret = response.json()["callback_secret"]
        assert secret
        client.portal.call(asyncio.sleep, 0.2)  # let the background delivery run
    assert route.called
    request = route.calls[0].request
    assert verify_signature(
        secret,
        request.headers["X-Ravn-Timestamp"],
        request.content,
        request.headers["X-Ravn-Signature"],
    )


def test_lookup_callback_must_be_https(client: TestClient) -> None:
    response = client.post(
        "/v1/lookup/ip",
        headers=TOKEN,
        json={"value": "8.8.8.8", "callback_url": "http://bot.example.com/hook"},
    )
    assert response.status_code == 422


def test_task_flow(client: TestClient, services: Services) -> None:
    # no callback_url: the connection is held and the finished task answered on the same
    # session with 200 (ADR-0025) — no drain needed, the runner runs concurrently
    answered = client.post("/v1/tasks", headers=TOKEN, json={"text": "8.8.8.8, example.com"})
    assert answered.status_code == 200
    task = answered.json()
    assert task["state"] == "finished"
    assert task["counts"]["finished"] == 2
    task_id = task["id"]
    events = client.get(f"/v1/tasks/{task_id}/events", headers=TOKEN).json()
    assert events["events"]
    listed = client.get("/v1/tasks?state=all", headers=TOKEN).json()
    assert any(t["id"] == task_id for t in listed)


def test_task_with_blank_callback_url_holds_the_session(
    client: TestClient, services: Services
) -> None:
    answered = client.post("/v1/tasks", headers=TOKEN, json={"text": "8.8.8.8", "callback_url": ""})
    assert answered.status_code == 200
    assert answered.json()["state"] == "finished"


def test_task_with_callback_delivers_signed_document(
    client: TestClient, services: Services, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cb, "_RETRY_DELAY_SECONDS", 0)
    with respx.mock:
        route = respx.post("https://bot.example.com/hook").mock(return_value=httpx.Response(200))
        accepted = client.post(
            "/v1/tasks",
            headers=TOKEN,
            json={"text": "8.8.8.8", "callback_url": "https://bot.example.com/hook"},
        )
        assert accepted.status_code == 202
        secret = accepted.json()["callback_secret"]
        client.portal.call(services.runner.drain)
        client.portal.call(asyncio.sleep, 0.2)
    assert route.called
    request = route.calls[0].request
    assert verify_signature(
        secret,
        request.headers["X-Ravn-Timestamp"],
        request.content,
        request.headers["X-Ravn-Signature"],
    )


# --- token management (ADR-0023)


def test_token_endpoints_need_the_admin_secret(client: TestClient) -> None:
    assert client.get("/v1/tokens").status_code == 401
    assert client.get("/v1/tokens", headers=TOKEN).status_code == 401  # a normal token is not admin
    assert client.get("/v1/tokens", headers=ADMIN).status_code == 200


def test_create_use_and_revoke_a_token(client: TestClient) -> None:
    created = client.post("/v1/tokens", headers=ADMIN, json={"description": "slack-bot"})
    assert created.status_code == 201
    body = created.json()
    assert body["access_key"].startswith("ravn_ak_")
    token = body["token"]
    assert token.startswith("ravn_tok_")
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/v1/lookups", headers=headers).status_code == 200
    listed = client.get("/v1/tokens", headers=ADMIN).json()
    assert listed[0]["description"] == "slack-bot"
    assert token not in str(listed)
    assert client.delete(f"/v1/tokens/{body['access_key']}", headers=ADMIN).status_code == 204
    assert client.get("/v1/lookups", headers=headers).status_code == 401
    assert client.delete(f"/v1/tokens/{body['access_key']}", headers=ADMIN).status_code == 204
    assert client.delete("/v1/tokens/ravn_ak_unknown", headers=ADMIN).status_code == 404


def test_admin_endpoints_fail_closed_without_admin_secret(settings_factory, db, fake_redis) -> None:
    settings = settings_factory(admin_secret=None)
    svc = build_services(settings, database=db, redis_client=fake_redis)
    with TestClient(create_app(svc)) as c:
        assert c.get("/v1/tokens", headers=ADMIN).status_code == 401
        assert c.get("/v1/lookups", headers=TOKEN).status_code == 200  # bootstrap still guards /v1
    svc.db.close()
