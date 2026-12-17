"""API token store: create, list, revoke, validity (ADR-0023, src/ravn/core/tokens.py)."""

from __future__ import annotations

from ravn.core.db import Database
from ravn.core.tokens import TokenStore, hash_token


async def test_create_returns_pair_and_stores_only_the_hash(db: Database) -> None:
    store = TokenStore(db)
    access_key, token = await store.create("slack-bot")
    assert access_key.startswith("ravn_ak_")
    assert token.startswith("ravn_tok_")
    row = await db.fetchone(
        "SELECT token_hash, description FROM api_tokens WHERE access_key = ?", (access_key,)
    )
    assert row is not None
    assert row["token_hash"] == hash_token(token)
    assert token not in row["token_hash"]
    assert row["description"] == "slack-bot"


async def test_validity_and_last_used(db: Database) -> None:
    store = TokenStore(db)
    _, token = await store.create("bot")
    assert await store.is_valid(token)
    assert not await store.is_valid("ravn_tok_wrong")
    row = await db.fetchone("SELECT last_used_at, revoked_at FROM api_tokens")
    assert row is not None and row["last_used_at"] is not None and row["revoked_at"] is None


async def test_revoke_is_immediate_and_idempotent(db: Database) -> None:
    store = TokenStore(db)
    access_key, token = await store.create("bot")
    assert await store.revoke(access_key)
    assert await store.revoke(access_key)  # idempotent
    assert not await store.is_valid(token)
    assert not await store.revoke("ravn_ak_unknown")


async def test_list_never_contains_the_token(db: Database) -> None:
    store = TokenStore(db)
    _, token = await store.create("bot")
    listed = await store.list()
    assert len(listed) == 1
    assert listed[0].description == "bot"
    assert token not in str(listed)
