"""Settings from RAVN_* environment variables and Docker secrets (docs/configuration.md)."""

from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import BeforeValidator, Field, SecretStr, field_validator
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
    tasks_dir: Path | None = None
    builtin_tasks_dir: Path | None = None
    default_locale: str = "en"
    default_query_tlp: TLPValue = TLP.GREEN
    extract_max_iocs: int = Field(default=20, ge=1, le=100)
    task_timeout_seconds: float = Field(default=15.0, gt=0)
    provider_timeout_seconds: float = Field(default=10.0, gt=0)
    job_max_wait_seconds: float = Field(default=120.0, gt=0)
    result_retention: Duration = timedelta(hours=24)
    import_max_bytes: int = 5 * 1024 * 1024
    import_max_objects: int = 10_000
    providers_disabled: str = ""
    circuit_failures: int = Field(default=5, ge=1)
    circuit_cooldown_seconds: float = Field(default=60.0, ge=0)

    # --- interfaces
    discord_enabled: bool = True
    discord_token: SecretStr | None = None
    discord_sync_guild_ids: str = ""
    api_host: str = "0.0.0.0"
    api_port: int = 8080
    api_token: SecretStr | None = None
    """Bearer token for the REST API. Without it, every /v1 call is refused."""
    mcp_enabled: bool = False
    metrics_enabled: bool = False

    # --- logging
    log_level: str = "NOTICE"
    log_file: Path | None = None
    log_file_max_bytes: int = 10 * 1024 * 1024
    log_file_backup_count: int = 5
    log_stdout_format: Literal["text", "json"] = "text"

    # --- providers (docs/providers.md)
    abuseipdb_api_key: SecretStr | None = None
    greynoise_api_key: SecretStr | None = None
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

    @field_validator("default_locale")
    @classmethod
    def _lower(cls, value: str) -> str:
        return value.strip().lower() or "en"

    # --- derived values

    @property
    def database_path(self) -> Path:
        return self.data_dir / "ravn.sqlite3"

    @property
    def disabled_providers(self) -> frozenset[str]:
        return frozenset(p.strip() for p in self.providers_disabled.split(",") if p.strip())

    @property
    def sync_guild_ids(self) -> list[int]:
        return [int(g) for g in self.discord_sync_guild_ids.split(",") if g.strip().isdigit()]

    def task_dirs(self) -> list[Path]:
        """Built-in task directory first, then the operator's RAVN_TASKS_DIR (overrides)."""
        builtin = self.builtin_tasks_dir
        if builtin is None:
            for candidate in (_REPO_ROOT / "tasks", Path("/app/tasks")):
                if candidate.is_dir():
                    builtin = candidate
                    break
        return [d for d in (builtin, self.tasks_dir) if d is not None]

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
    """Settings from the environment, plus /run/secrets when it exists."""
    if SECRETS_DIR.is_dir() and "_secrets_dir" not in overrides:
        overrides["_secrets_dir"] = SECRETS_DIR
    return Settings(**overrides)
