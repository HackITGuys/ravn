"""Per-call callbacks: URL to shared secret, signing, delivery (ADR-0022)."""

from __future__ import annotations

import httpx
import pytest
import respx

from ravn.core import callbacks as cb
from ravn.core.callbacks import CallbackDelivery, CallbackError

MASTER = "test-callback-master"


def test_registration_converts_url_to_a_stable_secret() -> None:
    delivery = CallbackDelivery(httpx.AsyncClient(), MASTER, timeout=1)
    s1 = delivery.register("https://bot.example.com/hook", "task-1")
    s2 = delivery.register("https://bot.example.com/hook", "task-1")
    assert s1 == s2  # deterministic: derived from URL + call id
    assert delivery.register("https://bot.example.com/hook", "task-2") != s1
    assert delivery.register("https://other.example.com/hook", "task-1") != s1
    assert cb.hash_secret(s1) != s1


def test_registration_requires_https_and_no_credentials() -> None:
    delivery = CallbackDelivery(httpx.AsyncClient(), MASTER, timeout=1)
    with pytest.raises(CallbackError):
        delivery.register("http://bot.example.com/hook", "t")
    with pytest.raises(CallbackError):
        delivery.register("https://user:pass@bot.example.com/hook", "t")


def test_registration_refused_without_master_secret() -> None:
    delivery = CallbackDelivery(httpx.AsyncClient(), None, timeout=1)
    assert not delivery.enabled
    with pytest.raises(CallbackError):
        delivery.register("https://bot.example.com/hook", "t")


def test_signature_round_trip() -> None:
    body = b'{"hello":"world"}'
    sig = cb.sign("secret", "1700000000", body)
    assert cb.verify_signature("secret", "1700000000", body, sig)
    assert not cb.verify_signature("secret", "1700000000", body + b"x", sig)
    assert not cb.verify_signature("other", "1700000000", body, sig)
    assert not cb.verify_signature("secret", "1700000001", body, sig)


@respx.mock
async def test_delivery_posts_signed_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cb, "_RETRY_DELAY_SECONDS", 0)
    route = respx.post("https://bot.example.com/hook").mock(return_value=httpx.Response(200))
    async with httpx.AsyncClient() as http:
        delivery = CallbackDelivery(http, MASTER, timeout=1)
        secret = delivery.register("https://bot.example.com/hook", "task-1")
        ok = await delivery.deliver("https://bot.example.com/hook", secret, {"task": "1"})
    assert ok
    assert route.called
    request = route.calls[0].request
    ts = request.headers["X-Ravn-Timestamp"]
    sig = request.headers["X-Ravn-Signature"]
    assert cb.verify_signature(secret, ts, request.content, sig)


@respx.mock
async def test_delivery_retries_once_then_reports_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cb, "_RETRY_DELAY_SECONDS", 0)
    route = respx.post("https://bot.example.com/hook").mock(return_value=httpx.Response(500))
    async with httpx.AsyncClient() as http:
        delivery = CallbackDelivery(http, MASTER, timeout=1)
        ok = await delivery.deliver("https://bot.example.com/hook", "s" * 64, {"x": 1})
    assert not ok
    assert route.call_count == 2
