"""Settings: defaults, blank-is-unset, validation (src/ravn/config.py)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from ravn.config import Settings

REPO = Path(__file__).resolve().parents[1]


def test_defaults(settings_factory: Callable[..., Settings]) -> None:
    s = settings_factory()
    assert s.api_port == 8080
    assert s.task_max_iocs == 20
    assert s.cidr_max_addresses == 16
    assert s.result_retention == timedelta(hours=24)
    assert s.redis_url is None
    assert s.callback_timeout_seconds == 10.0


def test_blank_values_count_as_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RAVN_API_TOKEN", "")
    monkeypatch.setenv("RAVN_ADMIN_SECRET", "   ")
    monkeypatch.setenv("RAVN_LOOKUPS_DIR", "")
    s = Settings()
    assert s.api_token is None
    assert s.admin_secret is None
    assert s.lookups_dir is None


def test_redis_url_must_be_redis_scheme(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("RAVN_REDIS_URL", "http://localhost:6379")
    with pytest.raises(ValidationError):
        Settings()
    monkeypatch.setenv("RAVN_REDIS_URL", "redis://localhost:6379/0")
    assert Settings().redis_url is not None


def test_lookup_dirs_builtin_first(
    settings_factory: Callable[..., Settings], tmp_path: Path
) -> None:
    extra = tmp_path / "extra"
    s = settings_factory(lookups_dir=extra)
    dirs = s.lookup_dirs()
    assert dirs == [REPO / "lookups", extra]


def test_secret_values_cover_secrets(settings_factory: Callable[..., Settings]) -> None:
    s = settings_factory(api_token="boot", admin_secret="adm", callback_master_secret="cb")
    values = s.secret_values()
    assert "boot" in values and "adm" in values and "cb" in values


def test_duration_parsing(
    settings_factory: Callable[..., Settings], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RAVN_RESULT_RETENTION", "6h")
    assert settings_factory().result_retention == timedelta(hours=6)
