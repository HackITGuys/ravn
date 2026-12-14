"""Settings: a blank variable means unset, which is how a copied `.env` reads."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from ravn.config import Settings


def _settings(tmp_path: Path, **env: str) -> Settings:
    dotenv = tmp_path / ".env"
    dotenv.write_text("".join(f"{key}={value}\n" for key, value in env.items()), encoding="utf-8")
    return Settings(_env_file=dotenv)


def test_blank_api_token_is_unset(tmp_path: Path) -> None:
    """`RAVN_API_TOKEN=` must not read as a token that is set (docs/configuration.md)."""
    assert _settings(tmp_path, RAVN_API_TOKEN="").api_token is None


def test_blank_provider_credential_is_unset(tmp_path: Path) -> None:
    settings = _settings(tmp_path, RAVN_C99_API_KEY="")

    assert settings.c99_api_key is None


def test_blank_url_is_unset(tmp_path: Path) -> None:
    settings = _settings(tmp_path, RAVN_MISP_URL="")

    assert settings.misp_url is None


def test_blank_is_not_unset_for_a_required_field(tmp_path: Path) -> None:
    """Only optional fields collapse: `providers_disabled` is a comma list, not a credential."""
    settings = _settings(tmp_path, RAVN_PROVIDERS_DISABLED="")

    assert settings.providers_disabled == ""
    assert settings.disabled_providers == frozenset()


def test_a_set_value_survives(tmp_path: Path) -> None:
    settings = _settings(tmp_path, RAVN_API_TOKEN="abc123")

    assert settings.api_token is not None
    assert settings.api_token.get_secret_value() == "abc123"


def test_blank_path_is_unset(tmp_path: Path) -> None:
    """`RAVN_LOOKUPS_DIR=` must not read as `Path(".")`, which would load the cwd."""
    settings = _settings(tmp_path, RAVN_LOOKUPS_DIR="", RAVN_LOG_FILE="")

    assert settings.lookups_dir is None
    assert settings.log_file is None
    assert Path() not in settings.lookup_dirs()


def test_a_set_path_survives(tmp_path: Path) -> None:
    settings = _settings(tmp_path, RAVN_LOOKUPS_DIR=str(tmp_path / "extra"))

    assert settings.lookups_dir == tmp_path / "extra"


def test_reply_cache_settings_default_to_off_with_72h_and_5m(tmp_path: Path) -> None:
    """FR-ENG-14: no RAVN_REDIS_URL means no reply cache; valid 72 h, failed much less."""
    settings = _settings(tmp_path)

    assert settings.redis_url is None
    assert settings.redis_key_prefix == "ravn"
    assert settings.cache_ttl == timedelta(hours=72)
    assert settings.cache_error_ttl == timedelta(minutes=5)


def test_redis_url_accepts_redis_and_rediss_only(tmp_path: Path) -> None:
    settings = _settings(tmp_path, RAVN_REDIS_URL="redis://localhost:6379/0")
    assert settings.redis_url is not None
    assert settings.redis_url.get_secret_value() == "redis://localhost:6379/0"
    tls = _settings(tmp_path, RAVN_REDIS_URL="rediss://cache.example.com:6380/2")
    assert tls.redis_url is not None
    assert tls.redis_url.get_secret_value() == "rediss://cache.example.com:6380/2"
    with pytest.raises(ValidationError):
        _settings(tmp_path, RAVN_REDIS_URL="http://localhost:6379")


def test_redis_url_is_a_secret_so_a_password_stays_out_of_logs(tmp_path: Path) -> None:
    """NFR-SEC-01: the URL may embed a password, so it is a SecretStr and gets redacted."""
    settings = _settings(tmp_path, RAVN_REDIS_URL="rediss://:s3cret@cache.example.com:6380/0")
    assert any("s3cret" in value for value in settings.secret_values())
