"""The signed bot surface: issuance behind the admin secret, verification on /bot/*, webhooks
(src/ravn/adapters/api.py, ADR-0026, PLAN-TOKENIZATION.md)."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterator

import httpx
import pytest
import respx
from starlette.testclient import TestClient

from ravn.adapters.api import create_app
from ravn.core import callbacks as cb
from ravn.core.botauth import TOKEN_PREFIX, issue_token, verify_token, webhook_url
from ravn.core.botcreds import BotCredentialStore
from ravn.core.callbacks import verify_signature
from ravn.services import Services, build_services

ADMIN = {"Authorization": "Bearer test-admin"}
TOKEN = {"Authorization": "Bearer test-token"}


@pytest.fixture
def client(services: Services) -> Iterator[TestClient]:
    with TestClient(create_app(services)) as c:
        yield c


def mint_bot_token(
    client: TestClient, days: int | None = 30, description: str = "test-bot"
) -> dict:
    response = client.post(
        "/v1/bot/tokens", headers=ADMIN, json={"description": description, "days": days}
    )
    assert response.status_code == 201
    return response.json()


def test_bot_token_endpoints_need_the_admin_secret(client: TestClient) -> None:
    assert client.post("/v1/bot/tokens", json={"description": "x"}).status_code == 401
    assert (
        client.post("/v1/bot/tokens", headers=TOKEN, json={"description": "x"}).status_code == 401
    )
    assert client.get("/v1/bot/credentials").status_code == 401
    assert client.get("/v1/bot/credentials", headers=ADMIN).status_code == 200


def test_admin_endpoints_fail_closed_without_admin_secret(settings_factory, db, fake_redis) -> None:
    settings = settings_factory(admin_secret=None)
    svc = build_services(settings, database=db, redis_client=fake_redis)
    with TestClient(create_app(svc)) as c:
        assert c.post("/v1/bot/tokens", headers=ADMIN, json={"description": "x"}).status_code == 401
        assert c.get("/v1/bot/credentials", headers=ADMIN).status_code == 401
        assert c.get("/v1/lookups", headers=TOKEN).status_code == 200  # bootstrap still guards /v1
    svc.db.close()


def test_minted_bot_token_works_on_bot_and_v1(client: TestClient) -> None:
    body = mint_bot_token(client)
    assert body["access_key"].startswith("ravn_ak_")
    assert body["token"].startswith(TOKEN_PREFIX)
    assert body["expires_at"] is not None
    headers = {"Authorization": f"Bearer {body['token']}"}
    r = client.post("/bot/lookup/ip", headers=headers, json={"value": "8.8.8.8"})
    assert r.status_code == 200 and r.json()["results"][0]["ioc"]["value"] == "8.8.8.8"
    assert client.get("/bot/lookups", headers=headers).status_code == 200
    # signed bot tokens also open /v1 (and /mcp) — ADR-0006
    assert client.get("/v1/lookups", headers=headers).status_code == 200
    # the credential list never contains the token
    listed = client.get("/v1/bot/credentials", headers=ADMIN).json()
    assert listed[0]["id"] == body["access_key"]
    assert body["token"] not in str(listed)


def test_forever_bot_token_has_no_expiry(client: TestClient) -> None:
    body = mint_bot_token(client, days=None)
    assert body["expires_at"] is None
    headers = {"Authorization": f"Bearer {body['token']}"}
    r = client.post(
        "/bot/lookup/hash", headers=headers, json={"value": "d41d8cd98f00b204e9800998ecf8427e"}
    )
    assert r.status_code == 200


def test_days_zero_and_out_of_range_are_rejected(client: TestClient) -> None:
    for days in (0, -1, 366):
        response = client.post(
            "/v1/bot/tokens", headers=ADMIN, json={"description": "x", "days": days}
        )
        assert response.status_code == 422
        response = client.post(
            "/v1/bot/webhooks", headers=ADMIN, json={"description": "x", "days": days}
        )
        assert response.status_code == 422


def test_revoked_bot_token_stops_working_immediately(client: TestClient) -> None:
    body = mint_bot_token(client)
    headers = {"Authorization": f"Bearer {body['token']}"}
    assert client.get("/bot/lookups", headers=headers).status_code == 200
    assert (
        client.delete(f"/v1/bot/credentials/{body['access_key']}", headers=ADMIN).status_code == 204
    )
    assert client.get("/bot/lookups", headers=headers).status_code == 401
    assert client.get("/v1/lookups", headers=headers).status_code == 401
    # idempotent revoke, unknown id is 404
    assert (
        client.delete(f"/v1/bot/credentials/{body['access_key']}", headers=ADMIN).status_code == 204
    )
    assert client.delete("/v1/bot/credentials/ravn_ak_unknown", headers=ADMIN).status_code == 404


def test_expired_bot_token_is_rejected(client: TestClient, services: Services) -> None:
    start = time.time() - 10 * 86400
    access_key = BotCredentialStore.new_id("token")
    token = issue_token(services.bot_keys, sub=access_key, description="old", days=5, now=start)
    assert verify_token(services.bot_keys, token) is None  # expired in the verifier itself

    async def register() -> None:
        await services.bot_credentials.create(
            kind="token",
            description="old",
            days=5,
            credential=token,
            cred_id=access_key,
            start_date=start,
        )

    client.portal.call(register)
    headers = {"Authorization": f"Bearer {token}"}
    assert client.get("/bot/lookups", headers=headers).status_code == 401
    assert client.get("/v1/lookups", headers=headers).status_code == 401


def test_tampered_bot_token_is_rejected(client: TestClient) -> None:
    token = mint_bot_token(client)["token"]
    tampered = token[:-3] + ("AAA" if not token.endswith("AAA") else "BBB")
    assert (
        client.get("/bot/lookups", headers={"Authorization": f"Bearer {tampered}"}).status_code
        == 401
    )


def test_jwks_is_open_and_carries_only_the_public_key(
    client: TestClient, services: Services
) -> None:
    response = client.get("/v1/bot/jwks")
    assert response.status_code == 200
    key = response.json()["keys"][0]
    assert key["kty"] == "PQ" and key["alg"] == "ML-DSA-65" and key["kid"] == services.bot_keys.kid
    assert services.bot_keys.private_pem() not in response.text


def test_bot_shortcuts_cache_and_tasks(
    client: TestClient, services: Services, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers = {"Authorization": f"Bearer {mint_bot_token(client)['token']}"}
    assert client.post("/bot/ip", headers=headers, json={"value": "8.8.8.8"}).status_code == 200
    assert (
        client.post("/bot/domain", headers=headers, json={"value": "example.com"}).status_code
        == 200
    )
    assert client.post("/bot/nope", headers=headers, json={"value": "x"}).status_code == 404
    # a repeat question is answered from the lookup cache: same result id
    first = client.post("/bot/url", headers=headers, json={"value": "https://example.com/x"}).json()
    again = client.post("/bot/url", headers=headers, json={"value": "https://example.com/x"}).json()
    assert first["results"][0]["id"] == again["results"][0]["id"]
    # /bot/tasks is fire-and-forget with signed piece-by-piece delivery
    monkeypatch.setattr(cb, "_RETRY_DELAY_SECONDS", 0)
    with respx.mock:
        route = respx.post("https://bot.example.com/hook").mock(return_value=httpx.Response(200))
        accepted = client.post(
            "/bot/tasks",
            headers=headers,
            json={"text": "8.8.8.8 example.com", "callback_url": "https://bot.example.com/hook"},
        )
        assert accepted.status_code == 202
        secret = accepted.json()["callback_secret"]
        client.portal.call(services.runner.drain)
        client.portal.call(asyncio.sleep, 0.2)
    assert route.call_count == 3  # two target pieces + the final task document
    for call in route.calls:
        assert verify_signature(
            secret,
            call.request.headers["X-Ravn-Timestamp"],
            call.request.content,
            call.request.headers["X-Ravn-Signature"],
        )


def test_bot_per_provider_lookup_and_providers_list(client: TestClient) -> None:
    """ADR-0030 on the bot surface: /bot/providers lists, /bot/provider/* runs one provider."""
    headers = {"Authorization": f"Bearer {mint_bot_token(client)['token']}"}
    assert client.get("/bot/providers").status_code == 401
    response = client.get("/bot/providers", headers=headers)
    assert response.status_code == 200
    assert "shodan" in {p["name"] for p in response.json()}
    body = client.post(
        "/bot/provider/ipinfo/lookup/ip", headers=headers, json={"value": "8.8.8.0/24"}
    ).json()
    assert body["provider"] == "ipinfo" and body["targets"] == 1
    assert body["results"][0]["ioc"]["type"] == "cidr"
    assert [e["provider"] for e in body["entries"]] == ["ipinfo"]
    assert (
        client.post("/bot/provider/ipinfo/lookup/ip", json={"value": "8.8.8.8"}).status_code == 401
    )
    assert (
        client.post(
            "/bot/provider/nope/lookup/ip", headers=headers, json={"value": "8.8.8.8"}
        ).status_code
        == 404
    )


def test_webhook_url_answers_and_rejects_bad_urls(client: TestClient) -> None:
    created = client.post(
        "/v1/bot/webhooks", headers=ADMIN, json={"description": "hook-bot", "days": 30}
    )
    assert created.status_code == 201
    body = created.json()
    url = body["url"]
    assert url.startswith(f"/bot/hook/{body['webhook_id']}.")
    # no bearer header needed: the URL itself is the credential
    ok = client.post(url, json={"lookup": "ip", "value": "8.8.8.8"})
    assert ok.status_code == 200 and ok.json()["results"][0]["ioc"]["value"] == "8.8.8.8"
    # the webhook can also run one provider only, and a whole CIDR range (ADR-0030)
    scoped = client.post(url, json={"lookup": "ip", "provider": "shodan", "value": "8.8.8.0/24"})
    assert scoped.status_code == 200
    scoped_body = scoped.json()
    assert scoped_body["provider"] == "shodan" and scoped_body["targets"] == 1
    assert scoped_body["results"][0]["ioc"]["type"] == "cidr"
    assert [e["provider"] for e in scoped_body["entries"]] == ["shodan"]
    # tampered signature -> 401 (flip the first char: the last char of a base64url value can
    # carry unused padding bits, so flipping it may decode to the same bytes)
    head, _, sig = url.rpartition(".")
    bad_url = f"{head}.{('A' if sig[0] != 'A' else 'B')}{sig[1:]}"
    assert client.post(bad_url, json={"lookup": "ip", "value": "8.8.8.8"}).status_code == 401
    # unknown webhook id -> 401
    assert (
        client.post(
            "/bot/hook/wh_deadbeef.deadbeef", json={"lookup": "ip", "value": "8.8.8.8"}
        ).status_code
        == 401
    )
    # revoked -> 401
    assert (
        client.delete(f"/v1/bot/credentials/{body['webhook_id']}", headers=ADMIN).status_code == 204
    )
    assert client.post(url, json={"lookup": "ip", "value": "8.8.8.8"}).status_code == 401


def test_expired_webhook_url_is_rejected(client: TestClient, services: Services) -> None:
    start = time.time() - 10 * 86400
    wh_id = BotCredentialStore.new_id("webhook")
    url = webhook_url(services.bot_keys, wh_id, start + 5 * 86400)
    sig = url.rsplit(".", 1)[1]

    async def register() -> None:
        await services.bot_credentials.create(
            kind="webhook",
            description="old-hook",
            days=5,
            credential=sig,
            cred_id=wh_id,
            start_date=start,
        )

    client.portal.call(register)
    assert client.post(url, json={"lookup": "ip", "value": "8.8.8.8"}).status_code == 401
