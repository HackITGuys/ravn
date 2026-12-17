"""Signed bot credentials: bearer tokens and unique webhook URLs (PLAN-TOKENIZATION.md, ADR-0026).

A bot token is `ravn_bt_<base64url(claims)>.<base64url(signature)>` where the claims travel in
the token itself and the ML-DSA-65 (post-quantum) signature covers the exact claim bytes:

    claims = {"kid", "sub" (access key), "description", "iat" (start date, unix s),
              "days" (1-365, or null = forever), "scope": "bot"}

Verification on every request = signature valid under the central public key **and**
`now < iat + days*86400` (no expiry when `days` is null). Revocation is separate: the
`bot_credentials` registry is checked by the caller (a stateless signature cannot be revoked
on its own). `days = 0` is rejected at issuance — a token born expired is useless; use
`days: null` for forever.

A webhook capability URL is `/bot/hook/<wh_id>.<base64url(sig)>` with
`sig = mldsa_sign("hook:<wh_id>:<exp>")` (`exp` = unix seconds, or `never`); the signature
and the embedded expiry are verified on each call, no DB lookup needed for validity.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from dataclasses import dataclass

from ravn.core.keys import SigningKeys

TOKEN_PREFIX = "ravn_bt_"  # noqa: S105 - a prefix, not a credential
WEBHOOK_ID_PREFIX = "wh_"
HOOK_PATH = "/bot/hook/"
MAX_DAYS = 365
"""Longest lifetime of an issued credential, in days. `None` means forever."""

NEVER = "never"


class CredentialError(ValueError):
    """The credential is malformed or its parameters are out of range (e.g. days=0)."""


@dataclass(frozen=True)
class BotClaims:
    """The claims inside a signed bot token."""

    kid: str
    sub: str
    """The access key — the stable id used in logs and revocation."""

    description: str
    iat: float
    """Start date, unix seconds."""

    days: int | None
    """Registered lifetime in days; None = forever."""

    scope: str = "bot"

    @property
    def expires_at(self) -> float | None:
        """Absolute expiry, unix seconds; None when the credential never expires."""
        if self.days is None:
            return None
        return self.iat + self.days * 86400

    def is_expired(self, now: float) -> bool:
        exp = self.expires_at
        return exp is not None and now >= exp


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def validate_days(days: int | None) -> int | None:
    """The registered lifetime: 1-365 days, or None for forever. 0 is rejected."""
    if days is None:
        return None
    if not 1 <= days <= MAX_DAYS:
        raise CredentialError(f"days must be 1-{MAX_DAYS} or null (forever); got {days}")
    return days


def issue_token(
    keys: SigningKeys, *, sub: str, description: str, days: int | None, now: float | None = None
) -> str:
    """Sign and return a bot bearer token. The token itself is returned once by the API."""
    days = validate_days(days)
    iat = time.time() if now is None else now
    claims = {
        "kid": keys.kid,
        "sub": sub,
        "description": description,
        "iat": int(iat),
        "days": days,
        "scope": "bot",
    }
    payload = json.dumps(claims, separators=(",", ":"), sort_keys=True).encode()
    claims_b64 = _b64url_encode(payload)
    signature = keys.sign(claims_b64.encode())
    return f"{TOKEN_PREFIX}{claims_b64}.{_b64url_encode(signature)}"


def verify_token(keys: SigningKeys, token: str, *, now: float | None = None) -> BotClaims | None:
    """Verify a bot bearer token: format, signature, key id and expiry. None when invalid."""
    if not token.startswith(TOKEN_PREFIX):
        return None
    body = token[len(TOKEN_PREFIX) :]
    claims_b64, dot, sig_b64 = body.partition(".")
    if not dot or not claims_b64 or not sig_b64:
        return None
    try:
        signature = _b64url_decode(sig_b64)
        claims_raw = _b64url_decode(claims_b64)
        claims = json.loads(claims_raw)
    except ValueError, UnicodeDecodeError:
        return None
    if not isinstance(claims, dict):
        return None
    if not keys.verify(claims_b64.encode(), signature):
        return None
    try:
        parsed = BotClaims(
            kid=str(claims["kid"]),
            sub=str(claims["sub"]),
            description=str(claims["description"]),
            iat=float(claims["iat"]),
            days=None if claims["days"] is None else int(claims["days"]),
            scope=str(claims.get("scope", "bot")),
        )
    except KeyError, TypeError, ValueError:
        return None
    if parsed.kid != keys.kid or parsed.scope != "bot":
        return None
    current = time.time() if now is None else now
    if parsed.is_expired(current):
        return None
    return parsed


def hash_credential(secret: str) -> str:
    """SHA-256 of a token or webhook signature — all that is stored at rest (ADR-0023 rule)."""
    return hashlib.sha256(secret.encode()).hexdigest()


def _hook_message(wh_id: str, expires_at: float | None) -> bytes:
    """The exact bytes a webhook signature covers: the id and the embedded expiry."""
    exp = NEVER if expires_at is None else str(int(expires_at))
    return f"hook:{wh_id}:{exp}".encode()


def webhook_signature(keys: SigningKeys, wh_id: str, expires_at: float | None) -> bytes:
    """The signature embedded in a webhook capability URL."""
    return keys.sign(_hook_message(wh_id, expires_at))


def webhook_url(keys: SigningKeys, wh_id: str, expires_at: float | None) -> str:
    """The unique capability URL a bot calls: `/bot/hook/<wh_id>.<sig>`, shown once."""
    sig = _b64url_encode(webhook_signature(keys, wh_id, expires_at))
    return f"{HOOK_PATH}{wh_id}.{sig}"


def verify_webhook(
    keys: SigningKeys,
    wh_id: str,
    sig_b64: str,
    expires_at: float | None,
    *,
    now: float | None = None,
) -> bool:
    """Verify a webhook capability URL: the signature over `"hook:<wh_id>:<exp>"` under the
    central public key, and the embedded expiry against `now` (a URL whose time is up stops
    working even though its signature is valid). `expires_at` comes from the credential row,
    which mirrors what was signed at issuance."""
    if not wh_id.startswith(WEBHOOK_ID_PREFIX):
        return False
    try:
        signature = _b64url_decode(sig_b64)
    except ValueError, UnicodeDecodeError:
        return False
    if not keys.verify(_hook_message(wh_id, expires_at), signature):
        return False
    current = time.time() if now is None else now
    return expires_at is None or current < expires_at
