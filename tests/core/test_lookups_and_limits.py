"""Lookup files (FR-ENG-01, FR-ENG-06), cache (FR-ENG-08) and rate limits (FR-ENG-09)."""

from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest

from ravn.core.cache import Cache
from ravn.core.db import Database
from ravn.core.lookups import LookupFileError, load_lookups, validate_lookups
from ravn.core.models import Finding, IoC, IoCType
from ravn.core.ratelimit import CircuitBreaker, Limiter, QuotaExhaustedError, RateLimit
from ravn.providers import provider_info

REPO = Path(__file__).resolve().parents[2]


def test_builtin_functions_are_valid() -> None:
    functions = load_lookups([REPO / "lookups"])
    assert {"ip", "domain", "url", "hash", "vulnerability"} <= set(functions.lookups)
    assert set(functions.scans) == {"url"}
    assert validate_lookups(functions, provider_info()) == []


def test_a_bulk_task_maps_each_type_to_one_function() -> None:
    """POST /v1/tasks relies on this mapping, so it must follow the loaded files."""
    functions = load_lookups([REPO / "lookups"])
    assert functions.function_for(IoCType.IPV4) is functions.lookups["ip"]
    assert functions.function_for(IoCType.SHA256) is functions.lookups["hash"]
    assert functions.function_for(IoCType.KB) is functions.lookups["vulnerability"]
    assert functions.function_for(IoCType.EMAIL) is None  # no function accepts it
    assert functions.function_for(IoCType.ATTACK) is None  # ATT&CK is not a function
    assert functions.scan_for(IoCType.URL) is functions.scans["url"]
    assert functions.scan_for(IoCType.IPV4) is None


def test_operator_functions_override_builtins(tmp_path: Path) -> None:
    (tmp_path / "ip.yaml").write_text(
        "name: ip\nkind: lookup\ndescription: Custom\naccepts: [ipv4]\n"
        "providers: [{name: abuseipdb}]\n",
        encoding="utf-8",
    )
    functions = load_lookups([REPO / "lookups", tmp_path])
    assert functions.lookups["ip"].description == "Custom"


@pytest.mark.parametrize(
    "content",
    [
        "name: Bad Name\nkind: lookup\ndescription: x\naccepts: [ipv4]\nproviders: [{name: a}]\n",
        "name: x\nkind: maybe\ndescription: x\naccepts: [ipv4]\nproviders: [{name: a}]\n",
        "name: x\nkind: lookup\ndescription: x\naccepts: []\nproviders: [{name: a}]\n",
        "name: x\nkind: lookup\ndescription: x\naccepts: [ipv4]\nproviders: []\nextra: 1\n",
        "{not yaml",
    ],
)
def test_invalid_function_files(tmp_path: Path, content: str) -> None:
    (tmp_path / "bad.yaml").write_text(content, encoding="utf-8")
    with pytest.raises(LookupFileError):
        load_lookups([tmp_path])


def test_a_scan_must_match_a_lookup(tmp_path: Path) -> None:
    """A scan inherits its lookup's providers, so it cannot exist on its own."""
    (tmp_path / "scan.yaml").write_text(
        "name: nowhere\nkind: scan\ndescription: x\naccepts: [url]\nsubmit: [{name: urlscan}]\n",
        encoding="utf-8",
    )
    problems = validate_lookups(load_lookups([tmp_path]), provider_info())
    assert any("no lookup 'nowhere' to run first" in p for p in problems)


def test_a_lookup_needs_a_provider(tmp_path: Path) -> None:
    (tmp_path / "empty.yaml").write_text(
        "name: empty\nkind: lookup\ndescription: x\naccepts: [ipv4]\n", encoding="utf-8"
    )
    problems = validate_lookups(load_lookups([tmp_path]), provider_info())
    assert any("a lookup needs at least one provider" in p for p in problems)


def test_a_scan_cannot_add_its_own_lookup_providers(tmp_path: Path) -> None:
    (tmp_path / "base.yaml").write_text(
        "name: url\nkind: lookup\ndescription: x\naccepts: [url]\nproviders: [{name: urlscan}]\n",
        encoding="utf-8",
    )
    (tmp_path / "scan.yaml").write_text(
        "name: url\nkind: scan\ndescription: x\naccepts: [url]\n"
        "providers: [{name: virustotal}]\nsubmit: [{name: urlscan}]\n",
        encoding="utf-8",
    )
    problems = validate_lookups(load_lookups([tmp_path]), provider_info())
    assert any("inherits the providers of its lookup function" in p for p in problems)


def test_validation_catches_wiring_mistakes(tmp_path: Path) -> None:
    (tmp_path / "t.yaml").write_text(
        "name: t\nkind: lookup\ndescription: x\naccepts: [cve]\n"
        "providers: [{name: nosuch}, {name: abuseipdb}]\nverdict: {weights: {other: 2}}\n",
        encoding="utf-8",
    )
    problems = validate_lookups(load_lookups([tmp_path]), provider_info())
    assert any("unknown provider 'nosuch'" in p for p in problems)
    assert any("'abuseipdb' supports none of" in p for p in problems)
    assert any("weights" in p for p in problems)


async def test_cache_round_trip_and_expiry(db: Database) -> None:
    cache = Cache(db)
    ioc = IoC(type=IoCType.IPV4, value="8.8.8.8", original="8.8.8.8")
    finding = Finding.model_validate(
        {
            "provider": "p",
            "provider_name": "P",
            "ioc": ioc,
            "status": "ok",
            "tlp": "green",
            "fetched_at": "2026-01-01T00:00:00Z",
        }
    )
    key = Cache.key("p", ioc, {"a": 1})
    assert key == Cache.key("p", ioc, {"a": 1}) != Cache.key("p", ioc, {"a": 2})
    assert await cache.get(key) is None
    await cache.set(key, finding, timedelta(hours=1))
    assert await cache.get(key) == finding
    await cache.set(key, finding, timedelta(seconds=-1))  # ttl <= 0: not stored, old entry kept
    assert cache.hit_rate == 0.5
    await db.execute("UPDATE cache SET expires_at = 0")
    assert await cache.get(key) is None


def test_circuit_breaker_opens_and_recovers() -> None:
    now = [0.0]
    breaker = CircuitBreaker(failures=2, cooldown=10, clock=lambda: now[0])
    breaker.record_failure()
    assert breaker.allow() and breaker.state == "closed"
    breaker.record_failure()
    assert not breaker.allow() and breaker.state == "open"
    now[0] = 11
    assert breaker.allow() and breaker.state == "half-open"
    breaker.record_success()
    assert breaker.state == "closed"


async def test_daily_quota() -> None:
    limiter = Limiter(RateLimit(per_day=2))
    await limiter.acquire()
    await limiter.acquire()
    assert limiter.remaining_today == 0
    with pytest.raises(QuotaExhaustedError):
        await limiter.acquire()


def test_rate_limit_windows() -> None:
    limit = RateLimit(per_second=1, per_minute=30, windows=((5, 30.0),))
    assert sorted(limit.all_windows()) == [(1, 1.0), (5, 30.0), (30, 60.0)]


# --- edge cases: every shipped function checks local intel first; file corners -----------


def test_every_builtin_lookup_checks_local_intel() -> None:
    """FR-ENG-05: every shipped lookup function consults the local intel store."""
    functions = load_lookups([REPO / "lookups"])
    for definition in functions.lookups.values():
        names = [ref.name for ref in definition.providers]
        assert names, definition.name
        assert "local_intel" in names, definition.name
    # The remote-heavy functions check it before any source that could be asked about the
    # indicator; `vulnerability` answers KB numbers from the store and MISP instead.
    for name in ("ip", "domain", "url", "hash"):
        assert functions.lookups[name].providers[0].name == "local_intel"


_BASE = "name: {name}\nkind: {kind}\ndescription: {desc}\naccepts: [{accepts}]\n{extra}"


def _fn(
    name: str = "x",
    kind: str = "lookup",
    desc: str = "x",
    accepts: str = "ipv4",
    extra: str = "providers: [{name: abuseipdb}]\n",
) -> str:
    return _BASE.format(name=name, kind=kind, desc=desc, accepts=accepts, extra=extra)


@pytest.mark.parametrize(
    "content",
    [
        _fn(extra="providers: [{name: abuseipdb}]\ntimeout_seconds: 0\n"),  # timeout must be > 0
        _fn(extra="providers: [{name: abuseipdb}]\ntimeout_seconds: -3\n"),
        _fn(desc="d" * 101),  # description longer than 100 characters
        _fn(name="x" * 33),  # name longer than 32 characters
        _fn(accepts="nosuchtype"),  # not an IoC type
        _fn(extra="providers: [{name: abuseipdb}]\nverdict: {strategy: median}\n"),
    ],
)
def test_more_invalid_function_files(tmp_path: Path, content: str) -> None:
    (tmp_path / "bad.yaml").write_text(content, encoding="utf-8")
    with pytest.raises(LookupFileError):
        load_lookups([tmp_path])


def test_a_scan_that_names_a_non_submitting_source_is_a_validation_problem(
    tmp_path: Path,
) -> None:
    """FR-ENG-06: load accepts the file, `validate_lookups` rejects the wiring."""
    (tmp_path / "base.yaml").write_text(
        "name: url\nkind: lookup\ndescription: x\naccepts: [url]\nproviders: [{name: urlscan}]\n",
        encoding="utf-8",
    )
    (tmp_path / "scan.yaml").write_text(
        "name: url\nkind: scan\ndescription: x\naccepts: [url]\nsubmit: [{name: abuseipdb}]\n",
        encoding="utf-8",
    )
    problems = validate_lookups(load_lookups([tmp_path]), provider_info())
    assert any("does not support submit" in p for p in problems)


@pytest.mark.xfail(
    reason="load_lookups leaks TypeError for a YAML document that is not a mapping "
    "(`{**data, ...}` on a list); it should raise LookupFileError like it does for "
    "schema errors, so `ravn --check` prints 'configuration error: ...' instead of a "
    "traceback",
    strict=True,
)
def test_a_function_file_that_is_not_a_mapping_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "list.yaml").write_text("- just\n- a\n- list\n", encoding="utf-8")
    with pytest.raises(LookupFileError):
        load_lookups([tmp_path])


def test_a_scan_whose_accepts_differ_from_its_lookup_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "base.yaml").write_text(
        "name: url\nkind: lookup\ndescription: x\naccepts: [url]\nproviders: [{name: urlscan}]\n",
        encoding="utf-8",
    )
    (tmp_path / "scan.yaml").write_text(
        "name: url\nkind: scan\ndescription: x\naccepts: [domain]\nsubmit: [{name: urlscan}]\n",
        encoding="utf-8",
    )
    problems = validate_lookups(load_lookups([tmp_path]), provider_info())
    assert any("accepts must match" in p for p in problems)


def test_a_missing_lookup_directory_is_skipped_not_an_error(tmp_path: Path) -> None:
    functions = load_lookups([tmp_path / "does-not-exist", REPO / "lookups"])
    assert "ip" in functions.lookups


def test_non_yaml_files_in_a_lookup_directory_are_ignored(tmp_path: Path) -> None:
    (tmp_path / "notes.txt").write_text("not yaml", encoding="utf-8")
    (tmp_path / "README.md").write_text("# docs", encoding="utf-8")
    assert load_lookups([tmp_path]).lookups == {}


def test_an_empty_function_file_is_rejected(tmp_path: Path) -> None:
    """An empty .yaml is not a function: the file must at least name one."""
    (tmp_path / "empty.yaml").write_text("", encoding="utf-8")
    with pytest.raises(LookupFileError):
        load_lookups([tmp_path])
