"""The central signing key pair (src/ravn/core/keys.py, ADR-0026)."""

from __future__ import annotations

import pytest

from ravn.core.keys import KEY_FILE_NAME, SigningKeys, load_or_generate


def test_generate_and_reload_roundtrip(tmp_path) -> None:
    keys = SigningKeys.generate()
    reloaded = SigningKeys.from_pem(keys.private_pem())
    assert reloaded.kid == keys.kid
    message = b"hello"
    assert reloaded.verify(message, keys.sign(message))


def test_kid_is_stable_and_short() -> None:
    keys = SigningKeys.generate()
    assert len(keys.kid) == 8
    assert keys.kid == SigningKeys.from_pem(keys.private_pem()).kid


def test_from_pem_rejects_non_mldsa() -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    other = ec.generate_private_key(ec.SECP256R1())
    pem = other.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode()
    with pytest.raises(ValueError, match="ML-DSA-65"):
        SigningKeys.from_pem(pem)


def test_load_or_generate_persists_once(tmp_path) -> None:
    import os

    first = load_or_generate(tmp_path, None)
    key_file = tmp_path / KEY_FILE_NAME
    assert key_file.is_file()
    if os.name != "nt":  # Windows chmod only toggles the read-only bit
        assert key_file.stat().st_mode & 0o777 == 0o600
    second = load_or_generate(tmp_path, None)
    assert second.kid == first.kid  # persisted, not regenerated


def test_configured_key_wins(tmp_path) -> None:
    configured = SigningKeys.generate()
    loaded = load_or_generate(tmp_path, configured.private_pem())
    assert loaded.kid == configured.kid
    assert not (tmp_path / KEY_FILE_NAME).exists()  # nothing persisted
