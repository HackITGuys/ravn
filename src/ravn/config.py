"""Settings from RAVN_* environment variables and Docker secrets (docs/configuration.md)."""

from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Any, Literal, get_args
from urllib.parse import urlsplit

from dotenv import dotenv_values
from pydantic import BeforeValidator, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from ravn.util import SECRETS_DIR, parse_duration

Duration = Annotated[timedelta, BeforeValidator(parse_duration)]

_REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="RAVN_", case_sensitive=False, extra="ignore")

    # --- core
    data_dir: Path = Path("/data")
    config_dir: Path = Path("/config")
    lookups_dir: Path | None = None
    builtin_lookups_dir: Path | None = None
    providers_dir: Path | None = None
    """Extra provider directory (ADR-0028); its files override built-in providers by name."""

    builtin_providers_dir: Path | None = None
    """Where the built-in provider files are read from. Normally unset: the image's
    providers/ is used, or a checkout's when Ravn runs from the repository."""
    task_max_iocs: int = Field(default=20, ge=1, le=100)
    """Indicators one `POST /v1/tasks` handles; the rest are counted as skipped."""

    cidr_max_addresses: int = Field(default=16, ge=1, le=256)
    """Addresses one `/v1/lookup/ip` request may expand a CIDR block or range to."""

    event_wait_max_seconds: float = Field(default=30.0, ge=0, le=120)
    """Longest `GET /v1/tasks/{id}/events` waits for a new event before answering."""

    result_retention: Duration = timedelta(hours=24)
    import_max_bytes: int = 5 * 1024 * 1024
    """Kept for the import endpoints; see docs/configuration.md."""

    # --- Redis: the task event log (ADR-0015)
    redis_url: SecretStr | None = None
    """Connection for the task event log, e.g. redis://localhost:6379/0.

    Secret because the URL may embed a password. Unset: the event log falls back to the
    SQLite `task_events` table."""

    redis_key_prefix: str = "ravn"
    """Prefix of every key Ravn writes to Redis."""

    # --- API and tokens (ADR-0023, docs/api-tokens.md)
    api_host: str = "0.0.0.0"
    api_port: int = 8080
    api_token: SecretStr | None = None
    """Bootstrap bearer token for the REST API and the MCP endpoint. Without it, only tokens
    created through /v1/tokens authenticate."""

    admin_secret: SecretStr | None = None
    """Managed administrator secret: the bearer credential on the /v1/tokens endpoints that
    generate and revoke API tokens (ADR-0023). Unset: the token endpoints refuse every call."""

    bot_signing_key: SecretStr | None = None
    """Managed ML-DSA-65 (post-quantum, FIPS 204) private key (PEM) that signs bot tokens and
    webhooks on issuance (ADR-0026/0027, PLAN-TOKENIZATION.md). Unset: a key is generated once
    and persisted under RAVN_DATA_DIR/bot_signing_key.pem."""

    callback_master_secret: SecretStr | None = None
    """Managed secret every per-call callback shared secret is derived from with HMAC
    (ADR-0022). Unset: calls that register a callback_url are refused."""

    callback_timeout_seconds: float = Field(default=10.0, gt=0)
    """Per-attempt timeout when Ravn delivers a signed callback."""

    metrics_enabled: bool = False

    # --- logging
    log_level: str = "NOTICE"
    log_file: Path | None = None
    log_file_max_bytes: int = 10 * 1024 * 1024
    log_file_backup_count: int = 5
    log_stdout_format: Literal["text", "json"] = "text"

    @field_validator("redis_url")
    @classmethod
    def _redis_scheme(cls, value: SecretStr | None) -> SecretStr | None:
        if value is not None:
            scheme = urlsplit(value.get_secret_value()).scheme
            if scheme not in {"redis", "rediss"}:
                raise ValueError("RAVN_REDIS_URL must start with redis:// or rediss://")
        return value

    @model_validator(mode="before")
    @classmethod
    def _blank_path_is_unset(cls, values: Any) -> Any:
        """A blank path variable means unset: `Path("")` would otherwise arrive as the cwd."""
        if not isinstance(values, dict):
            return values
        for name, field in cls.model_fields.items():
            if type(None) not in get_args(field.annotation):
                continue
            value = values.get(name)
            if isinstance(value, str) and not value.strip():
                values[name] = None
        return values

    @model_validator(mode="after")
    def _blank_is_unset(self) -> Settings:
        """A blank value means unset, the way a copied `.env` or `env.example` provides it."""
        for name, field in type(self).model_fields.items():
            if type(None) not in get_args(field.annotation):
                continue
            value = getattr(self, name)
            if isinstance(value, SecretStr):
                if not value.get_secret_value().strip():
                    setattr(self, name, None)
            elif isinstance(value, str) and not value.strip():
                setattr(self, name, None)
        return self

    # --- derived values

    @property
    def database_path(self) -> Path:
        return self.data_dir / "ravn.sqlite3"

    def lookup_dirs(self) -> list[Path]:
        """Built-in lookup directory first, then the operator's RAVN_LOOKUPS_DIR (overrides)."""
        builtin = self.builtin_lookups_dir
        if builtin is None:
            for candidate in (_REPO_ROOT / "lookups", Path("/app/lookups")):
                if candidate.is_dir():
                    builtin = candidate
                    break
        return [d for d in (builtin, self.lookups_dir) if d is not None]

    def provider_dirs(self) -> list[Path]:
        """Built-in provider directory first, then RAVN_PROVIDERS_DIR (overrides, ADR-0028)."""
        builtin = self.builtin_providers_dir
        if builtin is None:
            for candidate in (_REPO_ROOT / "providers", Path("/app/providers")):
                if candidate.is_dir():
                    builtin = candidate
                    break
        return [d for d in (builtin, self.providers_dir) if d is not None]

    def secret_values(self) -> list[str]:
        """Every configured secret, for log redaction."""
        values: list[str] = []
        for name in type(self).model_fields:
            value = getattr(self, name)
            if isinstance(value, SecretStr):
                values.append(value.get_secret_value())
        return values


def load_settings(**overrides: Any) -> Settings:
    """Settings from the environment, the working directory's `.env`, plus /run/secrets."""
    if SECRETS_DIR.is_dir() and "_secrets_dir" not in overrides:
        overrides["_secrets_dir"] = SECRETS_DIR
    overrides.setdefault("_env_file", ".env")
    _export_dotenv(".env")
    return Settings(**overrides)


def _export_dotenv(path: str) -> None:
    """Mirror a .env file's RAVN_* values into os.environ (never overriding real env vars) so
    read_secret() also sees provider keys named by key_env, which are not Settings fields."""
    env_path = Path(path)
    if not env_path.is_file():
        return
    for key, value in dotenv_values(env_path).items():
        if key and key.startswith("RAVN_") and value is not None:
            os.environ.setdefault(key, value)
