"""API token management (ADR-0023, docs/api-tokens.md).

The managed admin secret (`RAVN_ADMIN_SECRET`) is the bearer credential on the /v1/tokens
endpoints. Each generated token is a pair: a stable `access_key` (`ravn_ak_…`, logged and
revocable) and the bearer `token` (`ravn_tok_…`, returned once). Only SHA-256(token) is stored,
alongside a description and the created/revoked/last-used timestamps.
"""

from __future__ import annotations

import hashlib
import secrets
import time
from dataclasses import dataclass

from ravn.core.db import Database
from ravn.logging import get_logger

log = get_logger(__name__)

ACCESS_KEY_PREFIX = "ravn_ak_"
TOKEN_PREFIX = "ravn_tok_"  # noqa: S105 - a prefix, not a credential


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass(frozen=True)
class TokenInfo:
    access_key: str
    description: str
    created_at: float
    revoked_at: float | None
    last_used_at: float | None


class TokenStore:
    """The `api_tokens` table: create, list, revoke, and the per-request validity check."""

    def __init__(self, db: Database) -> None:
        self._db = db

    async def create(self, description: str) -> tuple[str, str]:
        """Register a new token with its description. Returns (access_key, token) once."""
        access_key = ACCESS_KEY_PREFIX + secrets.token_hex(8)
        token = TOKEN_PREFIX + secrets.token_urlsafe(32)
        now = time.time()
        await self._db.execute(
            "INSERT INTO api_tokens (access_key, token_hash, description, created_at)"
            " VALUES (?, ?, ?, ?)",
            (access_key, hash_token(token), description, now),
        )
        log.notice(
            "api token created", extra={"access_key": access_key, "description": description}
        )
        return access_key, token

    async def list(self) -> list[TokenInfo]:
        """Every registered token, without the secret. Never returns the token itself."""
        rows = await self._db.fetchall(
            "SELECT access_key, description, created_at, revoked_at, last_used_at"
            " FROM api_tokens ORDER BY created_at DESC"
        )
        return [
            TokenInfo(
                access_key=str(row["access_key"]),
                description=str(row["description"]),
                created_at=float(row["created_at"]),
                revoked_at=None if row["revoked_at"] is None else float(row["revoked_at"]),
                last_used_at=None if row["last_used_at"] is None else float(row["last_used_at"]),
            )
            for row in rows
        ]

    async def revoke(self, access_key: str) -> bool:
        """Revoke one access key. False when there is no such key; idempotent."""
        row = await self._db.fetchone(
            "SELECT revoked_at FROM api_tokens WHERE access_key = ?", (access_key,)
        )
        if row is None:
            return False
        if row["revoked_at"] is None:
            await self._db.execute(
                "UPDATE api_tokens SET revoked_at = ? WHERE access_key = ?",
                (time.time(), access_key),
            )
            log.notice("api token revoked", extra={"access_key": access_key})
        return True

    async def is_valid(self, token: str) -> bool:
        """Bearer check: the hash matches a non-revoked token. Touches last_used_at."""
        row = await self._db.fetchone(
            "SELECT revoked_at FROM api_tokens WHERE token_hash = ?", (hash_token(token),)
        )
        if row is None or row["revoked_at"] is not None:
            return False
        await self._db.execute(
            "UPDATE api_tokens SET last_used_at = ? WHERE token_hash = ?",
            (time.time(), hash_token(token)),
        )
        return True
