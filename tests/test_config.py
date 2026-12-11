"""Settings: a blank variable means unset, which is how a copied `.env` reads."""

from __future__ import annotations

from pathlib import Path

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
