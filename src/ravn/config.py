"""Settings from RAVN_* environment variables and Docker secrets (docs/configuration.md)."""

from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Any, Literal, get_args
from urllib.parse import urlsplit

from pydantic import BeforeValidator, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from ravn.intel.tlp import TLP, TLPValue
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
    default_query_tlp: TLPValue = TLP.GREEN
    task_max_iocs: int = Field(default=20, ge=1, le=100)
    """Indicators one `POST /v1/tasks` handles; the rest are counted as skipped."""
    lookup_timeout_seconds: float = Field(default=15.0, gt=0)
    cidr_max_addresses: int = Field(default=16, ge=1, le=256)
    """Addresses one `/v1/lookup/ip` request may expand a CIDR block or range to."""
    event_wait_max_seconds: float = Field(default=30.0, ge=0, le=120)
    """Longest `GET /v1/tasks/{id}/events` waits for a new event before answering."""
    provider_timeout_seconds: float = Field(default=10.0, gt=0)
    result_retention: Duration = timedelta(hours=24)
    import_max_bytes: int = 5 * 1024 * 1024
    import_max_objects: int = 10_000
    providers_disabled: str = ""
    circuit_failures: int = Field(default=5, ge=1)
    circuit_cooldown_seconds: float = Field(default=60.0, ge=0)
    health_check_interval: Duration = timedelta(minutes=5)
    """How often the background reachability check runs; 0 switches it off."""
    health_probe_timeout_seconds: float = Field(default=3.0, gt=0)

    # --- reply cache (Redis, FR-ENG-14)
    redis_url: SecretStr | None = None
    """Connection for the persistent reply cache, e.g. redis://localhost:6379/0.

    Secret because the URL may embed a password. Unset: no reply cache; only the
    per-provider SQLite cache runs."""

    redis_key_prefix: str = "ravn"
    """Prefix of every key Ravn writes to Redis."""

    cache_ttl: Duration = timedelta(hours=72)
    """How long a valid reply is cached (FR-ENG-14)."""

    cache_error_ttl: Duration = timedelta(minutes=5)
    """How long a failed lookup is cached: much less than a valid reply."""

    # --- interface (the HTTP API is the only one, ADR-0008)
    api_host: str = "0.0.0.0"
    api_port: int = 8080
    api_token: SecretStr | None = None
    """Bearer token for the REST API. Without it, every /v1 call is refused."""
    metrics_enabled: bool = False

    # --- logging
    log_level: str = "NOTICE"
    log_file: Path | None = None
    log_file_max_bytes: int = 10 * 1024 * 1024
    log_file_backup_count: int = 5
    log_stdout_format: Literal["text", "json"] = "text"

    # --- providers (docs/providers.md)
    abuseipdb_api_key: SecretStr | None = None
    ipinfo_token: SecretStr | None = None
    ipinfo_tier: Literal["lite", "max"] = "lite"
    shodan_api_key: SecretStr | None = None
    criminalip_api_key: SecretStr | None = None
    c99_api_key: SecretStr | None = None
    urlscan_api_key: SecretStr | None = None
    urlscan_default_visibility: Literal["public", "unlisted", "private"] = "private"
    urlquery_api_key: SecretStr | None = None
    virustotal_api_key: SecretStr | None = None
    virustotal_allow_upload: bool = False
    abusech_auth_key: SecretStr | None = None
    abusech_malwarebazaar_tier: Literal["community", "business"] = "community"
    malpedia_api_key: SecretStr | None = None
    nvd_api_key: SecretStr | None = None
    vulncheck_api_key: SecretStr | None = None
    github_token: SecretStr | None = None
    dependencytrack_url: str | None = None
    dependencytrack_api_key: SecretStr | None = None
    dependencytrack_verify_tls: bool = True
    misp_url: str | None = None
    misp_api_key: SecretStr | None = None
    misp_verify_tls: bool = True
    otx_api_key: SecretStr | None = None
    circl_pdns_user: str | None = None
    circl_pdns_password: SecretStr | None = None
    mnemonic_api_key: SecretStr | None = None
    hibp_api_key: SecretStr | None = None
    freshrss_url: str | None = None
    freshrss_user: str | None = None
    freshrss_api_password: SecretStr | None = None
    freshrss_verify_tls: bool = True

    @field_validator("misp_url", "dependencytrack_url", "freshrss_url")
    @classmethod
    def _strip_slash(cls, value: str | None) -> str | None:
        return value.rstrip("/") + "/" if value else None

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
        """A blank path variable means unset: `Path("")` would otherwise arrive as the cwd.

        `RAVN_LOOKUPS_DIR=` used to add the working directory as a lookup directory, which is
        never what an empty variable is meant to say.
        """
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
        """A blank value means unset, the way a copied `.env` or `env.example` provides it.

        Otherwise `RAVN_API_TOKEN=` would count as a token that is set, and every blank
        provider credential as configured, so `--check` would report sources that answer 401.
        """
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

    @property
    def disabled_providers(self) -> frozenset[str]:
        return frozenset(p.strip() for p in self.providers_disabled.split(",") if p.strip())

    def lookup_dirs(self) -> list[Path]:
        """Built-in lookup directory first, then the operator's RAVN_LOOKUPS_DIR (overrides)."""
        builtin = self.builtin_lookups_dir
        if builtin is None:
            for candidate in (_REPO_ROOT / "lookups", Path("/app/lookups")):
                if candidate.is_dir():
                    builtin = candidate
                    break
        return [d for d in (builtin, self.lookups_dir) if d is not None]

    @property
    def subscribers_file(self) -> Path:
        return self.config_dir / "subscribers.yaml"

    def secret_values(self) -> list[str]:
        """Every configured secret, for log redaction."""
        values: list[str] = []
        for name in type(self).model_fields:
            value = getattr(self, name)
            if isinstance(value, SecretStr):
                values.append(value.get_secret_value())
        return values

    @staticmethod
    def provider_override(provider: str, key: str) -> str | None:
        """Per-provider override such as RAVN_SHODAN_TLP (environment only)."""
        return os.environ.get(f"RAVN_{provider.upper()}_{key.upper()}") or None


def load_settings(**overrides: Any) -> Settings:
    """Settings from the environment, the working directory's `.env`, plus /run/secrets.

    The dotenv file serves `ravn` run from a checkout; in the container the variables come
    from the environment or from `/run/secrets`, and both outrank it. Tests build `Settings`
    directly and inherit none of it.
    """
    if SECRETS_DIR.is_dir() and "_secrets_dir" not in overrides:
        overrides["_secrets_dir"] = SECRETS_DIR
    overrides.setdefault("_env_file", ".env")
    return Settings(**overrides)
