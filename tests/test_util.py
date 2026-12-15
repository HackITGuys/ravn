"""Small shared helpers: durations, secrets, bounded JSON, time (src/ravn/util.py)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ravn.util import JSONLimitError, load_json_limited, parse_duration, read_secret, utcnow


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (90, timedelta(seconds=90)),
        (2.5, timedelta(seconds=2.5)),
        (timedelta(hours=1), timedelta(hours=1)),
        ("90", timedelta(seconds=90)),
        ("30s", timedelta(seconds=30)),
        ("5m", timedelta(minutes=5)),
        ("6h", timedelta(hours=6)),
        ("24h", timedelta(hours=24)),
        ("90d", timedelta(days=90)),
        ("2w", timedelta(weeks=2)),
        ("1.5h", timedelta(hours=1.5)),
        (" 10M ", timedelta(minutes=10)),  # case and whitespace are tolerated
        ("0", timedelta(0)),
    ],
)
def test_parse_duration_accepts_numbers_and_units(value: object, expected: timedelta) -> None:
    assert parse_duration(value) == expected


@pytest.mark.parametrize("value", ["", "abc", "10x", "-5m", "1 h 30m", "h", "1..5h", None])
def test_parse_duration_rejects_what_it_cannot_read(value: object) -> None:
    """An unreadable RAVN_*_TTL or interval must fail loudly, not become a zero timeout."""
    with pytest.raises(ValueError, match="invalid duration"):
        parse_duration(value)


def test_read_secret_prefers_the_environment_over_the_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """NFR-SEC-01: /run/secrets/<name> is the fallback; the environment wins."""
    (tmp_path / "ravn_api_token").write_text("from-file\n", encoding="utf-8")
    monkeypatch.setenv("RAVN_API_TOKEN", "from-env")
    assert read_secret("RAVN_API_TOKEN", tmp_path) == "from-env"
    monkeypatch.delenv("RAVN_API_TOKEN")
    assert read_secret("RAVN_API_TOKEN", tmp_path) == "from-file"


def test_read_secret_missing_everywhere_or_blank_file(tmp_path: Path) -> None:
    assert read_secret("RAVN_NOT_SET_ANYWHERE", tmp_path) is None
    (tmp_path / "ravn_blank").write_text("   \n", encoding="utf-8")
    assert read_secret("RAVN_BLANK", tmp_path) is None  # a blank file means unset too


def test_read_secret_ignores_an_empty_environment_value(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An empty variable is not a value: the secret file still counts."""
    (tmp_path / "ravn_key").write_text("from-file", encoding="utf-8")
    monkeypatch.setenv("RAVN_KEY", "")
    assert read_secret("RAVN_KEY", tmp_path) == "from-file"


def test_load_json_limited_accepts_up_to_the_limits() -> None:
    document = '{"a": [' + "1," * 10 + "1]}"
    assert load_json_limited(document, max_bytes=1024, max_depth=64) == {"a": [1] * 11}
    exactly = '"' + "x" * 98 + '"'  # 100 bytes of valid JSON
    assert load_json_limited(exactly, max_bytes=100) == "x" * 98  # the limit is inclusive


def test_load_json_limited_rejects_oversize_and_deep_documents() -> None:
    """FR-INT-08 / NFR-SEC-03: imports are bounded by size and nesting depth."""
    with pytest.raises(JSONLimitError, match="bytes"):
        load_json_limited("x" * 101, max_bytes=100)
    deep = "[" * 65 + "]" * 65
    with pytest.raises(JSONLimitError, match="deeper than 64"):
        load_json_limited(deep, max_bytes=1_000_000, max_depth=64)
    at_limit = "[" * 64 + "]" * 64  # exactly 64 levels is fine
    assert load_json_limited(at_limit, max_bytes=1_000_000, max_depth=64) is not None


def test_load_json_limited_passes_through_broken_json() -> None:
    """Malformed JSON is a JSONDecodeError, not silently accepted; only size/depth wrap."""
    import json

    with pytest.raises(json.JSONDecodeError):
        load_json_limited("{not json", max_bytes=1024)


def test_utcnow_is_timezone_aware() -> None:
    now = utcnow()
    assert isinstance(now, datetime) and now.tzinfo is UTC
