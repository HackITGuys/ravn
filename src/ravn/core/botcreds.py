"""The `bot_credentials` registry: signed bot tokens and webhooks (ADR-0026).

Signed credentials are stateless, so this table is what makes them revocable and auditable:
every request checks `revoked_at` in addition to the signature/expiry, and `last_used_at` is
touched on use. Only SHA-256 of the token/signature is stored (`credential_hash`), never the
credential itself (the ADR-0023 rule). `start_date` + `registered_days` mirror the claims that
travel inside the signed token, for listing and audit.
"""

from __future__ import annotations

import secrets
import sqlite3
import time
from dataclasses import dataclass

from ravn.core.botauth import WEBHOOK_ID_PREFIX, hash_credential
from ravn.core.db import Database
from ravn.logging import get_logger

log = get_logger(__name__)

TOKEN_ID_PREFIX = "ravn_ak_"  # noqa: S105 - a prefix, not a credential
"""Bot token ids reuse the access-key shape of ADR-0023."""


@dataclass(frozen=True)
class BotCredential:
    id: str
    kind: str  # "token" | "webhook"
    description: str
    start_date: float
    registered_days: int | None
    """None = forever."""

    revoked_at: float | None
    last_used_at: float | None

    @property
    def expires_at(self) -> float | None:
        if self.registered_days is None:
            return None
        return self.start_date + self.registered_days * 86400


class BotCredentialStore:
    """Create, list, revoke and check bot credentials."""

    def __init__(self, db: Database) -> None:
        self._db = db

    @staticmethod
    def new_id(kind: str) -> str:
        """A fresh credential id: `wh_…` for webhooks, the `ravn_ak_…` shape for tokens."""
        if kind == "webhook":
            return WEBHOOK_ID_PREFIX + secrets.token_hex(8)
        return TOKEN_ID_PREFIX + secrets.token_hex(8)

    async def create(
        self,
        *,
        kind: str,
        description: str,
        days: int | None,
        credential: str,
        cred_id: str | None = None,
        start_date: float | None = None,
    ) -> BotCredential:
        """Register a new credential. `credential` is the token/signature; only its hash is
        stored. `cred_id`/`start_date` let the caller mint a credential whose signed claims embed
        its own id and start date."""
        cred_id = cred_id if cred_id is not None else self.new_id(kind)
        start = time.time() if start_date is None else start_date
        await self._db.execute(
            "INSERT INTO bot_credentials"
            " (id, kind, description, start_date, registered_days, credential_hash)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (cred_id, kind, description, start, days, hash_credential(credential)),
        )
        log.notice(
            "bot credential created",
            extra={"id": cred_id, "kind": kind, "description": description, "days": days},
        )
        return BotCredential(
            id=cred_id,
            kind=kind,
            description=description,
            start_date=start,
            registered_days=days,
            revoked_at=None,
            last_used_at=None,
        )

    async def get(self, cred_id: str) -> BotCredential | None:
        row = await self._db.fetchone("SELECT * FROM bot_credentials WHERE id = ?", (cred_id,))
        return None if row is None else self._row_to(row)

    async def list(self) -> list[BotCredential]:
        rows = await self._db.fetchall(
            "SELECT id, kind, description, start_date, registered_days, revoked_at, last_used_at"
            " FROM bot_credentials ORDER BY start_date DESC"
        )
        return [self._row_to(row) for row in rows]

    async def revoke(self, cred_id: str) -> bool:
        """Revoke one credential. False when there is no such id; idempotent."""
        row = await self._db.fetchone(
            "SELECT revoked_at FROM bot_credentials WHERE id = ?", (cred_id,)
        )
        if row is None:
            return False
        if row["revoked_at"] is None:
            await self._db.execute(
                "UPDATE bot_credentials SET revoked_at = ? WHERE id = ?",
                (time.time(), cred_id),
            )
            log.notice("bot credential revoked", extra={"id": cred_id})
        return True

    async def is_active(self, cred_id: str) -> bool:
        """The revocation check on the hot path: not revoked. Touches last_used_at."""
        row = await self._db.fetchone(
            "SELECT revoked_at FROM bot_credentials WHERE id = ?", (cred_id,)
        )
        if row is None or row["revoked_at"] is not None:
            return False
        await self._db.execute(
            "UPDATE bot_credentials SET last_used_at = ? WHERE id = ?", (time.time(), cred_id)
        )
        return True

    @staticmethod
    def _row_to(row: sqlite3.Row) -> BotCredential:
        return BotCredential(
            id=str(row["id"]),
            kind=str(row["kind"]),
            description=str(row["description"]),
            start_date=float(row["start_date"]),
            registered_days=None if row["registered_days"] is None else int(row["registered_days"]),
            revoked_at=None if row["revoked_at"] is None else float(row["revoked_at"]),
            last_used_at=None if row["last_used_at"] is None else float(row["last_used_at"]),
        )
