"""End to end over the ASGI app: token bootstrap, lookup, task with signed callback."""

from __future__ import annotations

import asyncio

import httpx
import pytest
import respx
from starlette.testclient import TestClient

from ravn.adapters.api import create_app
from ravn.core import callbacks as cb
from ravn.core.callbacks import verify_signature
from ravn.services import Services

ADMIN = {"Authorization": "Bearer test-admin"}
TOKEN = {"Authorization": "Bearer test-token"}


@pytest.fixture
def client(services: Services) -> TestClient:
    with TestClient(create_app(services)) as c:
        yield c


def test_full_flow(client: TestClient, services: Services, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cb, "_RETRY_DELAY_SECONDS", 0)
    # open endpoints
    assert client.get("/healthz").json() == {"status": "ok"}
    # guarded endpoints
    assert client.get("/v1/lookups").status_code == 401
    assert client.get("/v1/lookups", headers=TOKEN).status_code == 200
    # a lookup
    body = client.post(
        "/v1/lookup/url", headers=TOKEN, json={"value": "https://example.com/x"}
    ).json()
    assert body["results"][0]["ioc"]["value"] == "https://example.com/x"
    # a task with a signed callback
    with respx.mock:
        route = respx.post("https://bot.example.com/hook").mock(return_value=httpx.Response(200))
        accepted = client.post(
            "/v1/tasks",
            headers=TOKEN,
            json={"text": "8.8.8.8 example.com", "callback_url": "https://bot.example.com/hook"},
        )
        assert accepted.status_code == 202
        secret = accepted.json()["callback_secret"]
        client.portal.call(services.runner.drain)
        client.portal.call(asyncio.sleep, 0.2)
    # piece by piece (one POST per target) plus the final whole-task document (ADR-0025)
    assert route.call_count == 3
    for call in route.calls:
        request = call.request
        assert verify_signature(
            secret,
            request.headers["X-Ravn-Timestamp"],
            request.content,
            request.headers["X-Ravn-Signature"],
        )
    task = client.get(f"/v1/tasks/{accepted.json()['id']}", headers=TOKEN).json()
    assert task["state"] == "finished"
    # mint a token with the admin secret and use it
    created = client.post("/v1/tokens", headers=ADMIN, json={"description": "e2e"})
    assert created.status_code == 201
    new_token = created.json()["token"]
    assert (
        client.get("/v1/lookups", headers={"Authorization": f"Bearer {new_token}"}).status_code
        == 200
    )
