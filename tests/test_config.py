"""Settings: a blank variable means unset, which is how a copied `.env` reads."""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from ravn.config import Settings
from ravn.intel.tlp import TLP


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


# --- env.example and the environment -------------------------------------------------
#
# env.example is the template operators copy; every variable it names must be a real
# Settings field, and the file as a whole must load into a valid Settings.

REPO = Path(__file__).resolve().parents[1]


def _env_example_assignments() -> list[tuple[str, str, bool]]:
    """(name, value, commented-out) of every `RAVN_*=...` line in env.example."""
    found: list[tuple[str, str, bool]] = []
    for raw in (REPO / "env.example").read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        commented = line.startswith("#")
        if commented:
            line = line[1:].strip()
        if "=" in line:
            name, value = line.split("=", 1)
            if name.strip().startswith("RAVN_"):
                found.append((name.strip(), value, commented))
    return found


def test_env_example_only_names_real_settings_fields() -> None:
    """Every *active* assignment in env.example must be a real Settings field."""
    assignments = _env_example_assignments()
    assert assignments, "env.example should list the variables"
    active = [name for name, _, commented in assignments if not commented]
    assert active, "env.example should set at least one variable"
    for name in active:
        assert name.removeprefix("RAVN_").lower() in Settings.model_fields, name


def _subscriber_example_secret_names() -> set[str]:
    """Every `*_env` variable name config/subscribers.example.yaml references a secret by,
    in active entries and in the commented-out examples alike."""
    import re

    text = (REPO / "config" / "subscribers.example.yaml").read_text("utf-8")
    return set(
        re.findall(
            r"\b(?:url_env|token_env|username_env|password_env):\s*([A-Za-z_][A-Za-z0-9_]*)", text
        )
    )


def test_env_example_commented_variables_are_real_fields_or_subscriber_secrets() -> None:
    """Commented-out examples are documentation: a commented `RAVN_*` name is either a real
    Settings field or a secret the alerting subscribers reference by name (ADR-0018) —
    those live in the environment, not in Settings, and in subscribers.yaml, not here."""
    referenced = _subscriber_example_secret_names()
    for name, _, commented in _env_example_assignments():
        if commented:
            assert (
                name.removeprefix("RAVN_").lower() in Settings.model_fields or name in referenced
            ), name


def test_subscriber_example_secrets_are_documented_in_env_example() -> None:
    """Every `*_env` name in subscribers.example.yaml has a commented example in env.example."""
    documented = {name for name, _, commented in _env_example_assignments() if commented}
    assert _subscriber_example_secret_names() <= documented


def test_env_example_loads_as_a_valid_settings_file() -> None:
    """The shipped template is a valid configuration: defaults land, blanks mean unset."""
    settings = Settings(_env_file=REPO / "env.example")
    assert settings.default_query_tlp is TLP.GREEN
    assert settings.task_max_iocs == 20
    assert settings.lookup_timeout_seconds == 15
    assert settings.cidr_max_addresses == 16
    assert settings.event_wait_max_seconds == 30
    assert settings.provider_timeout_seconds == 10
    assert settings.result_retention == timedelta(hours=24)
    assert settings.cache_ttl == timedelta(hours=72)
    assert settings.cache_error_ttl == timedelta(minutes=5)
    assert settings.health_check_interval == timedelta(minutes=5)
    assert settings.health_probe_timeout_seconds == 3
    assert settings.api_token is None  # RAVN_API_TOKEN= is blank in the template
    assert settings.metrics_enabled is False
    assert settings.log_level == "NOTICE"
    assert settings.log_stdout_format == "text"
    assert settings.ipinfo_tier == "lite"
    assert settings.urlscan_default_visibility == "private"
    assert settings.abusech_malwarebazaar_tier == "community"
    assert settings.virustotal_allow_upload is False
    assert settings.abuseipdb_api_key is None
    assert settings.misp_url is None
    assert settings.redis_url is None
    assert settings.lookups_dir is None  # the commented-out path stays unset
    assert settings.data_dir == Path("/data")


def test_environment_variables_are_case_insensitive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("ravn_api_token", "lowercase-token")
    settings = Settings()
    assert settings.api_token is not None
    assert settings.api_token.get_secret_value() == "lowercase-token"


def test_defaults_when_no_env_file_or_variables_exist(tmp_path: Path) -> None:
    settings = Settings(_env_file=tmp_path / "does-not-exist.env")
    assert settings.data_dir == Path("/data")
    assert settings.api_token is None
    assert settings.providers_disabled == ""
    assert settings.disabled_providers == frozenset()
    assert settings.redis_key_prefix == "ravn"
    assert settings.database_path == Path("/data/ravn.sqlite3")


# --- incorrect values are rejected, boundary values accepted ---------------------------


@pytest.mark.parametrize(
    ("env", "value"),
    [
        ("RAVN_TASK_MAX_IOCS", "0"),
        ("RAVN_TASK_MAX_IOCS", "-1"),
        ("RAVN_TASK_MAX_IOCS", "101"),
        ("RAVN_TASK_MAX_IOCS", "twenty"),
        ("RAVN_TASK_MAX_IOCS", "20.5"),
        ("RAVN_CIDR_MAX_ADDRESSES", "0"),
        ("RAVN_CIDR_MAX_ADDRESSES", "257"),
        ("RAVN_EVENT_WAIT_MAX_SECONDS", "-1"),
        ("RAVN_EVENT_WAIT_MAX_SECONDS", "121"),
        ("RAVN_LOOKUP_TIMEOUT_SECONDS", "0"),
        ("RAVN_LOOKUP_TIMEOUT_SECONDS", "-5"),
        ("RAVN_PROVIDER_TIMEOUT_SECONDS", "0"),
        ("RAVN_PROVIDER_TIMEOUT_SECONDS", "abc"),
        ("RAVN_CIRCUIT_FAILURES", "0"),
        ("RAVN_CIRCUIT_FAILURES", "-2"),
        ("RAVN_CIRCUIT_COOLDOWN_SECONDS", "-1"),
        ("RAVN_HEALTH_PROBE_TIMEOUT_SECONDS", "0"),
        ("RAVN_DEFAULT_QUERY_TLP", "purple"),
        ("RAVN_DEFAULT_QUERY_TLP", "TLP:AMBER+STRICT+"),
        ("RAVN_DEFAULT_QUERY_TLP", "1"),
        ("RAVN_METRICS_ENABLED", "maybe"),
        ("RAVN_VIRUSTOTAL_ALLOW_UPLOAD", "yes please"),
        ("RAVN_IPINFO_TIER", "pro"),
        ("RAVN_URLSCAN_DEFAULT_VISIBILITY", "hidden"),
        ("RAVN_ABUSECH_MALWAREBAZAAR_TIER", "enterprise"),
        ("RAVN_LOG_STDOUT_FORMAT", "xml"),
        ("RAVN_RESULT_RETENTION", "forever"),
        ("RAVN_RESULT_RETENTION", "-5m"),
        ("RAVN_RESULT_RETENTION", "10x"),
        ("RAVN_CACHE_TTL", ""),
        ("RAVN_CACHE_ERROR_TTL", "soon"),
        ("RAVN_HEALTH_CHECK_INTERVAL", "often"),
        ("RAVN_API_PORT", "eighty"),
        ("RAVN_API_PORT", "8080.5"),
        ("RAVN_IMPORT_MAX_BYTES", "five"),
        ("RAVN_REDIS_URL", "ftp://cache.example.com"),
        ("RAVN_REDIS_URL", "localhost:6379/0"),
    ],
)
def test_an_incorrect_value_is_a_validation_error(
    monkeypatch: pytest.MonkeyPatch, env: str, value: str
) -> None:
    """A wrong type, an out-of-range number, a bad enum or a malformed URL must fail loudly."""
    monkeypatch.setenv(env, value)
    with pytest.raises(ValidationError):
        Settings()


@pytest.mark.parametrize(
    ("env", "value", "field", "expected"),
    [
        ("RAVN_TASK_MAX_IOCS", "1", "task_max_iocs", 1),
        ("RAVN_TASK_MAX_IOCS", "100", "task_max_iocs", 100),
        ("RAVN_CIDR_MAX_ADDRESSES", "1", "cidr_max_addresses", 1),
        ("RAVN_CIDR_MAX_ADDRESSES", "256", "cidr_max_addresses", 256),
        ("RAVN_EVENT_WAIT_MAX_SECONDS", "0", "event_wait_max_seconds", 0.0),
        ("RAVN_EVENT_WAIT_MAX_SECONDS", "120", "event_wait_max_seconds", 120.0),
        ("RAVN_CIRCUIT_FAILURES", "1", "circuit_failures", 1),
        ("RAVN_CIRCUIT_COOLDOWN_SECONDS", "0", "circuit_cooldown_seconds", 0.0),
        ("RAVN_LOOKUP_TIMEOUT_SECONDS", "0.001", "lookup_timeout_seconds", 0.001),
        ("RAVN_API_PORT", "0", "api_port", 0),
        ("RAVN_API_PORT", "65535", "api_port", 65535),
        ("RAVN_DEFAULT_QUERY_TLP", "white", "default_query_tlp", TLP.CLEAR),  # TLP 1.0
        ("RAVN_DEFAULT_QUERY_TLP", "TLP:RED", "default_query_tlp", TLP.RED),
        ("RAVN_DEFAULT_QUERY_TLP", "amber+strict", "default_query_tlp", TLP.AMBER_STRICT),
        ("RAVN_DEFAULT_QUERY_TLP", " AMBER_STRICT ", "default_query_tlp", TLP.AMBER_STRICT),
        ("RAVN_METRICS_ENABLED", "true", "metrics_enabled", True),
        ("RAVN_METRICS_ENABLED", "1", "metrics_enabled", True),
        ("RAVN_METRICS_ENABLED", "no", "metrics_enabled", False),
        ("RAVN_VIRUSTOTAL_ALLOW_UPLOAD", "on", "virustotal_allow_upload", True),
        ("RAVN_IPINFO_TIER", "max", "ipinfo_tier", "max"),
        ("RAVN_URLSCAN_DEFAULT_VISIBILITY", "public", "urlscan_default_visibility", "public"),
        ("RAVN_ABUSECH_MALWAREBAZAAR_TIER", "business", "abusech_malwarebazaar_tier", "business"),
        ("RAVN_LOG_STDOUT_FORMAT", "json", "log_stdout_format", "json"),
        ("RAVN_RESULT_RETENTION", "90", "result_retention", timedelta(seconds=90)),
        ("RAVN_RESULT_RETENTION", "90d", "result_retention", timedelta(days=90)),
        ("RAVN_CACHE_TTL", "0", "cache_ttl", timedelta(0)),  # 0 disables the reply cache
        ("RAVN_HEALTH_CHECK_INTERVAL", "0", "health_check_interval", timedelta(0)),  # off
        ("RAVN_IMPORT_MAX_OBJECTS", "0", "import_max_objects", 0),
    ],
)
def test_a_boundary_or_aliased_value_is_accepted(
    monkeypatch: pytest.MonkeyPatch, env: str, value: str, field: str, expected: object
) -> None:
    monkeypatch.setenv(env, value)
    assert getattr(Settings(), field) == expected


def test_self_hosted_urls_get_exactly_one_trailing_slash(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RAVN_MISP_URL", "https://misp.example///")
    monkeypatch.setenv("RAVN_DEPENDENCYTRACK_URL", "https://dt.example")
    monkeypatch.setenv("RAVN_FRESHRSS_URL", "  ")
    settings = Settings()
    assert settings.misp_url == "https://misp.example/"
    assert settings.dependencytrack_url == "https://dt.example/"
    assert settings.freshrss_url is None  # blank means unset


def test_providers_disabled_is_a_comma_list_with_whitespace(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RAVN_PROVIDERS_DISABLED", " abuseipdb , otx ,, ")
    assert Settings().disabled_providers == frozenset({"abuseipdb", "otx"})


def test_secret_values_collects_every_configured_secret(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """NFR-SEC-01: every secret is listed once for log redaction; blanks are not secrets."""
    monkeypatch.setenv("RAVN_API_TOKEN", "token-123")
    monkeypatch.setenv("RAVN_ABUSEIPDB_API_KEY", "abuse-key")
    monkeypatch.setenv("RAVN_SHODAN_API_KEY", "   ")  # blank: unset, not a secret
    values = Settings().secret_values()
    assert "token-123" in values and "abuse-key" in values
    assert not any(not value.strip() for value in values)


def test_lookup_dirs_puts_builtin_first_and_keeps_only_set_paths(
    settings_factory: Callable[..., Settings], tmp_path: Path
) -> None:
    builtin = tmp_path / "builtin"
    extra = tmp_path / "extra"
    settings = settings_factory(builtin_lookups_dir=builtin, lookups_dir=extra)
    assert settings.lookup_dirs() == [builtin, extra]
    assert settings_factory(builtin_lookups_dir=builtin).lookup_dirs() == [builtin]
    # With nothing set, the repository's lookups/ is found.
    assert (REPO / "lookups") in settings_factory().lookup_dirs()


def test_provider_override_reads_the_environment_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert Settings.provider_override("abuseipdb", "tlp") is None
    monkeypatch.setenv("RAVN_ABUSEIPDB_TLP", "red")
    assert Settings.provider_override("abuseipdb", "tlp") == "red"
    monkeypatch.setenv("RAVN_ABUSEIPDB_TLP", "")
    assert Settings.provider_override("abuseipdb", "tlp") is None  # blank = no override
