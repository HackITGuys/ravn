"""Per-call callbacks: the callback URL is converted into a shared secret (ADR-0022).

Every call (`POST /v1/lookup/{function}`, `POST /v1/tasks`) may register a `callback_url`
(https only). Ravn derives the shared secret with HMAC-SHA256 over the URL and the call id,
using the managed master secret `RAVN_CALLBACK_MASTER_SECRET`:

    callback_secret = HMAC-SHA256(master, "<callback_url>|<call_id>")   (hex)

The secret is returned to the caller once (`callback_secret` in the response); only its
SHA-256 hash is stored. When the call's work is done, Ravn POSTs the JSON document to the
URL with a Stripe-style signature:

    X-Ravn-Timestamp: <unix seconds>
    X-Ravn-Signature: v1=<HMAC-SHA256(callback_secret, "<timestamp>.<raw body>")>

Bots verify with `verify_signature`. Delivery is retried once; a failed delivery is logged
and never fails the task. Ravn never follows redirects and never sends credentials in a URL.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from ravn.logging import get_logger
from ravn.metrics import CALLBACK_DELIVERIES

log = get_logger(__name__)

SIGNATURE_HEADER = "X-Ravn-Signature"
TIMESTAMP_HEADER = "X-Ravn-Timestamp"
_RETRY_DELAY_SECONDS = 5.0


class CallbackError(ValueError):
    """The callback registration is not acceptable (not https, no master secret, …)."""


def derive_secret(master_secret: str, callback_url: str, call_id: str) -> str:
    """Convert a callback URL registration into the shared secret for that call."""
    message = f"{callback_url}|{call_id}".encode()
    return hmac.new(master_secret.encode(), message, hashlib.sha256).hexdigest()


def hash_secret(secret: str) -> str:
    """The SHA-256 hex of a callback secret — this is all Ravn stores."""
    return hashlib.sha256(secret.encode()).hexdigest()


def sign(secret: str, timestamp: str, body: bytes) -> str:
    """The `v1=` signature of a callback delivery."""
    signed = f"{timestamp}.".encode() + body
    return "v1=" + hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()


def verify_signature(secret: str, timestamp: str, body: bytes, signature: str) -> bool:
    """Reference verification for bots: constant-time compare of the `v1=` signature."""
    expected = sign(secret, timestamp, body)
    return hmac.compare_digest(expected, signature)


def validate_callback_url(url: str) -> str:
    """A callback URL must be https with a host and no embedded credentials (NFR-SEC-02)."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise CallbackError("callback_url must be an https:// URL")
    if parts.username or parts.password:
        raise CallbackError("callback_url must not embed credentials")
    return url


class CallbackDelivery:
    """Registers per-call callback URLs and delivers signed payloads to them."""

    def __init__(self, http: httpx.AsyncClient, master_secret: str | None, timeout: float) -> None:
        self._http = http
        self._master = master_secret
        self._timeout = timeout

    @property
    def enabled(self) -> bool:
        """Callbacks need the managed master secret; without it registration is refused."""
        return self._master is not None

    def register(self, callback_url: str, call_id: str) -> str:
        """Convert the registration into the shared secret (returned once, never stored)."""
        if self._master is None:
            raise CallbackError("callbacks are disabled: RAVN_CALLBACK_MASTER_SECRET is not set")
        return derive_secret(self._master, validate_callback_url(callback_url), call_id)

    def secret_for(self, callback_url: str, call_id: str) -> str | None:
        """Re-derive the shared secret of an existing registration (delivery side)."""
        if self._master is None:
            return None
        return derive_secret(self._master, callback_url, call_id)

    async def deliver(self, callback_url: str, secret: str, payload: dict[str, Any]) -> bool:
        """POST the payload once, retry once after a pause. False when both attempts fail."""
        body = json.dumps(payload, separators=(",", ":")).encode()
        timestamp = str(int(time.time()))
        headers = {
            "Content-Type": "application/json",
            TIMESTAMP_HEADER: timestamp,
            SIGNATURE_HEADER: sign(secret, timestamp, body),
        }
        for attempt in (1, 2):
            try:
                response = await self._http.post(
                    callback_url, content=body, headers=headers, timeout=self._timeout
                )
                if response.status_code < 400:
                    CALLBACK_DELIVERIES.labels(outcome="ok").inc()
                    return True
                log.warning(
                    "callback answered with an error",
                    extra={"url": callback_url, "status": response.status_code, "attempt": attempt},
                )
            except httpx.HTTPError:
                log.warning(
                    "callback delivery failed", extra={"url": callback_url, "attempt": attempt}
                )
            if attempt == 1:
                await asyncio.sleep(_RETRY_DELAY_SECONDS)
        CALLBACK_DELIVERIES.labels(outcome="failed").inc()
        return False
