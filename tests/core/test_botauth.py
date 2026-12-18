"""Signed bot credentials: token issue/verify, webhook URLs (src/ravn/core/botauth.py, ADR-0026)."""

from __future__ import annotations

import time

import pytest

from ravn.core.botauth import (
    TOKEN_PREFIX,
    CredentialError,
    issue_token,
    validate_days,
    verify_token,
    verify_webhook,
    webhook_url,
)
from ravn.core.keys import SigningKeys


@pytest.fixture
def keys() -> SigningKeys:
    return SigningKeys.generate()


def test_issue_and_verify_roundtrip(keys: SigningKeys) -> None:
    token = issue_token(keys, sub="ravn_ak_abc", description="bot", days=30)
    assert token.startswith(TOKEN_PREFIX)
    claims = verify_token(keys, token)
    assert claims is not None
    assert claims.sub == "ravn_ak_abc"
    assert claims.description == "bot"
    assert claims.days == 30
    assert claims.kid == keys.kid
    assert claims.expires_at == claims.iat + 30 * 86400


def test_forever_token_never_expires(keys: SigningKeys) -> None:
    token = issue_token(keys, sub="ravn_ak_abc", description="bot", days=None)
    claims = verify_token(keys, token, now=time.time() + 400 * 86400)
    assert claims is not None and claims.days is None and claims.expires_at is None


def test_expired_token_fails(keys: SigningKeys) -> None:
    now = time.time()
    token = issue_token(keys, sub="ravn_ak_abc", description="bot", days=5, now=now - 10 * 86400)
    assert verify_token(keys, token, now=now) is None
    # still valid one second before expiry
    token2 = issue_token(keys, sub="ravn_ak_abc", description="bot", days=5, now=now)
    assert verify_token(keys, token2, now=now + 5 * 86400 - 1) is not None


def test_tampered_claims_fail(keys: SigningKeys) -> None:
    token = issue_token(keys, sub="ravn_ak_abc", description="bot", days=30)
    body = token[len(TOKEN_PREFIX) :]
    claims_b64, _, sig = body.partition(".")
    tampered = (
        TOKEN_PREFIX
        + claims_b64[:-2]
        + ("AA" if not claims_b64.endswith("AA") else "BB")
        + "."
        + sig
    )
    assert verify_token(keys, tampered) is None


def test_wrong_key_fails(keys: SigningKeys) -> None:
    other = SigningKeys.generate()
    token = issue_token(keys, sub="ravn_ak_abc", description="bot", days=30)
    assert verify_token(other, token) is None
    assert verify_token(keys, token) is not None


def test_malformed_tokens_fail_closed(keys: SigningKeys) -> None:
    assert verify_token(keys, "") is None
    assert verify_token(keys, "ravn_tok_whatever") is None
    assert verify_token(keys, TOKEN_PREFIX + "not-b64!.") is None
    assert verify_token(keys, TOKEN_PREFIX + "a.b.c") is None


@pytest.mark.parametrize("days", [1, 365, None])
def test_days_boundaries_accepted(days: int | None, keys: SigningKeys) -> None:
    assert validate_days(days) == days
    token = issue_token(keys, sub="ravn_ak_abc", description="bot", days=days)
    assert verify_token(keys, token) is not None


@pytest.mark.parametrize("days", [0, -1, 366, 10_000])
def test_days_out_of_range_rejected(days: int) -> None:
    with pytest.raises(CredentialError):
        validate_days(days)
    keys = SigningKeys.generate()
    with pytest.raises(CredentialError):
        issue_token(keys, sub="ravn_ak_abc", description="bot", days=days)


def test_webhook_url_roundtrip(keys: SigningKeys) -> None:
    exp = time.time() + 86400
    url = webhook_url(keys, "wh_abc123", exp)
    assert url.startswith("/bot/hook/wh_abc123.")
    sig = url.rsplit(".", 1)[1]
    assert verify_webhook(keys, "wh_abc123", sig, exp)
    # flipped signature char (first char — the last one can carry unused base64 padding bits)
    flipped = ("A" if sig[0] != "A" else "B") + sig[1:]
    assert not verify_webhook(keys, "wh_abc123", flipped, exp)
    # wrong id
    assert not verify_webhook(keys, "wh_other", sig, exp)
    # expired
    assert not verify_webhook(keys, "wh_abc123", sig, exp, now=exp + 1)
    # forever webhook
    url_forever = webhook_url(keys, "wh_abc123", None)
    sig_forever = url_forever.rsplit(".", 1)[1]
    assert verify_webhook(keys, "wh_abc123", sig_forever, None, now=time.time() + 10**9)
    # wrong key
    assert not verify_webhook(SigningKeys.generate(), "wh_abc123", sig_forever, None)
