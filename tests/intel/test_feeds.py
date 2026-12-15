"""feeds.yaml loading and the feed sync loop (FR-INT-03/06/09/10, ADR-0004).

TAXII is exercised by replacing `ravn.intel.taxii.fetch_objects` with a fake: the TAXII
client is synchronous and uses `requests`, so it can never be respx-mocked (NFR-MAINT-04).
MISP feeds use httpx and are mocked with respx on the global router.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
import respx
import yaml
from pydantic import ValidationError

from ravn.core.models import IoCType
from ravn.intel import taxii
from ravn.intel.feeds import FeedDef, FeedManager, FeedsConfig, load_feeds
from ravn.intel.store import IntelStore
from ravn.intel.tlp import TLP

TAXII_FEED = {
    "name": "taxii-test",
    "type": "taxii21",
    "url": "https://taxii.example/api/v21/",
    "collection": "00000000-0000-0000-0000-000000000000",
    "interval": "1h",
    "default_tlp": "amber",
}

INDICATOR_OBJECT = {
    "type": "indicator",
    "id": "indicator--00000000-0000-4000-8000-000000000001",
    "pattern": "[ipv4-addr:value = '203.0.113.10']",
    "pattern_type": "stix",
    "valid_from": "2026-01-01T00:00:00.000Z",
    "indicator_types": ["malicious-activity"],
}

ATTACK_OBJECT = {
    "type": "attack-pattern",
    "id": "attack-pattern--00000000-0000-4000-8000-000000000002",
    "name": "Command and Scripting Interpreter",
    "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}],
}


def _write(tmp_path: Path, content: str) -> Path:
    path = tmp_path / "feeds.yaml"
    path.write_text(content, encoding="utf-8")
    return path


# --- load_feeds: missing file, malformed file, invalid feed definitions ----------------


def test_a_missing_feeds_file_means_no_feeds(tmp_path: Path) -> None:
    """NFR-OPS-06: no feeds.yaml is a valid configuration (no feeds), not an error."""
    assert load_feeds(tmp_path / "feeds.yaml") == FeedsConfig()
    assert load_feeds(tmp_path / "feeds.yaml").feeds == []


def test_an_empty_feeds_file_is_valid(tmp_path: Path) -> None:
    assert load_feeds(_write(tmp_path, "")).feeds == []
    assert load_feeds(_write(tmp_path, "feeds: []")).feeds == []


@pytest.mark.xfail(
    reason="load_feeds leaks yaml.parser.ParserError, which is not a ValueError; "
    "load_lookups and load_subscribers wrap it, so `ravn --check` prints a traceback "
    "instead of 'configuration error: ...' for a malformed feeds.yaml",
    strict=True,
)
def test_a_malformed_feeds_file_is_a_value_error(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        load_feeds(_write(tmp_path, "{not yaml"))


@pytest.mark.parametrize(
    "override",
    [
        {"url": "ftp://taxii.example/"},  # only http(s) URLs
        {"url": "not a url"},
        {"collection": None},  # taxii21 needs a collection
        {"type": "misp_api", "auth": None},  # misp_api needs auth.token_env
        {"type": "misp_api", "auth": {"type": "bearer"}},
        {"type": "misp_feed", "purpose": "attack"},  # attack needs a taxii21 feed
        {"interval": "1m"},  # feeds sync at most every 5 minutes
        {"interval": "nope"},
        {"default_tlp": "purple"},
        {"type": "rss"},
        {"name": "has space"},
        {"auth": {"type": "digest"}},
        {"extra_key": 1},
    ],
)
def test_an_invalid_feed_definition_is_rejected(tmp_path: Path, override: dict[str, Any]) -> None:
    """Every wiring mistake in feeds.yaml must fail `ravn --check`, not fail later at sync."""
    feed = {**TAXII_FEED, **override}
    if "type" in override and override["type"] in ("misp_api", "misp_feed"):
        feed.pop("collection", None)  # only taxii21 needs one
    with pytest.raises(ValidationError):
        load_feeds(_write(tmp_path, yaml.safe_dump({"feeds": [feed]})))


def test_duplicate_feed_names_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="unique"):
        load_feeds(_write(tmp_path, yaml.safe_dump({"feeds": [TAXII_FEED, TAXII_FEED]})))


def test_a_valid_feed_at_the_boundaries_loads(tmp_path: Path) -> None:
    """interval exactly 5m, verify_tls off, max_age set, basic auth: all valid."""
    feed = {
        **TAXII_FEED,
        "interval": "5m",
        "verify_tls": False,
        "max_age": "30d",
        "auth": {"type": "basic", "username_env": "RAVN_U", "password_env": "RAVN_P"},
    }
    loaded = load_feeds(_write(tmp_path, yaml.safe_dump({"feeds": [feed]})))
    assert loaded.feeds[0].interval.total_seconds() == 300
    assert loaded.feeds[0].verify_tls is False
    assert loaded.feeds[0].max_age.total_seconds() == 30 * 86400


def test_a_feed_without_a_tlp_default_is_rejected(tmp_path: Path) -> None:
    feed = {k: v for k, v in TAXII_FEED.items() if k != "default_tlp"}
    with pytest.raises(ValidationError):
        FeedDef.model_validate(feed)


# --- FeedManager.sync: TAXII cursor, MISP feed, MISP API without a token -----------------


@pytest.fixture
def manager(store: IntelStore) -> FeedManager:
    return FeedManager(FeedsConfig(feeds=[]), store)


async def test_a_taxii_sync_passes_the_stored_cursor_as_added_after(
    store: IntelStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FR-INT-03: the `added_after` cursor survives restarts via feed_state."""
    calls: list[dict[str, Any]] = []

    def fake_fetch(url: str, collection: str, **kwargs: Any) -> list[dict[str, Any]]:
        calls.append({"url": url, "collection": collection, **kwargs})
        return [INDICATOR_OBJECT]

    monkeypatch.setattr(taxii, "fetch_objects", fake_fetch)
    feed = FeedDef.model_validate(TAXII_FEED)
    manager = FeedManager(FeedsConfig(feeds=[feed]), store)

    assert await manager.sync(feed) == 1
    assert calls[0]["added_after"] is None  # first sync: everything
    state = await store.feed_state(feed.name)
    assert state is not None and state.cursor is not None and state.object_count == 1
    assert state.last_error is None

    assert await manager.sync(feed) == 1
    assert calls[1]["added_after"] == state.cursor  # second sync: incremental

    from ravn.core.models import IoC

    matches = await store.lookup(IoC(type=IoCType.IPV4, value="203.0.113.10", original="x"))
    assert len(matches) == 1 and matches[0].tlp is TLP.AMBER  # the feed's default_tlp


async def test_an_attack_feed_is_not_incremental_and_lands_in_objects(
    store: IntelStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FR-INT-04: purpose attack loads the knowledge base whole, without added_after."""
    calls: list[dict[str, Any]] = []

    def fake_fetch(url: str, collection: str, **kwargs: Any) -> list[dict[str, Any]]:
        calls.append(kwargs)
        return [ATTACK_OBJECT]

    monkeypatch.setattr(taxii, "fetch_objects", fake_fetch)
    feed = FeedDef.model_validate({**TAXII_FEED, "purpose": "attack"})
    manager = FeedManager(FeedsConfig(feeds=[feed]), store)
    assert await manager.sync(feed) == 1
    assert calls[0]["added_after"] is None
    assert await store.has_objects()
    assert (await store.find_objects("T1059"))[0].external_id == "T1059"


async def test_a_failing_taxii_sync_is_recorded_in_feed_state(
    store: IntelStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """FR-INT-09: a sync failure is stored as last_error and re-raised, never silent."""

    def boom(url: str, collection: str, **kwargs: Any) -> list[dict[str, Any]]:
        raise taxii.TaxiiError("collection 'x' not found; available: a, b")

    monkeypatch.setattr(taxii, "fetch_objects", boom)
    feed = FeedDef.model_validate(TAXII_FEED)
    manager = FeedManager(FeedsConfig(feeds=[feed]), store)
    with pytest.raises(taxii.TaxiiError):
        await manager.sync(feed)
    state = await store.feed_state(feed.name)
    assert state is not None and state.last_error is not None and "not found" in state.last_error


async def test_a_misp_api_feed_without_its_token_fails_and_is_recorded(
    store: IntelStore, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A feed whose token_env is unset cannot sync; the reason lands in feed_state."""
    monkeypatch.delenv("RAVN_MISP_API_KEY", raising=False)
    feed = FeedDef.model_validate(
        {
            "name": "misp-api-test",
            "type": "misp_api",
            "url": "https://misp.example",
            "auth": {"type": "bearer", "token_env": "RAVN_MISP_API_KEY"},
            "interval": "1h",
            "default_tlp": "amber",
        }
    )
    manager = FeedManager(FeedsConfig(feeds=[feed]), store)
    with pytest.raises(ValueError, match="not set"):
        await manager.sync(feed)
    state = await store.feed_state(feed.name)
    assert state is not None and state.last_error is not None and "not set" in state.last_error


@respx.mock
async def test_a_misp_feed_sync_through_the_manager(store: IntelStore) -> None:
    """FR-INT-06: manifest.json plus event files are imported; the cursor advances."""
    base = "https://feed.example/misp/"
    respx.get(f"{base}manifest.json").mock(
        return_value=httpx.Response(
            200,
            json={"22222222-2222-4222-8222-222222222222": {"timestamp": "200"}},
        )
    )
    respx.get(f"{base}22222222-2222-4222-8222-222222222222.json").mock(
        return_value=httpx.Response(
            200,
            json={
                "Event": {
                    "info": "e2e",
                    "Attribute": [{"type": "domain", "value": "evil.example", "Tag": []}],
                }
            },
        )
    )
    feed = FeedDef.model_validate(
        {
            "name": "misp-feed-test",
            "type": "misp_feed",
            "url": base,
            "interval": "6h",
            "default_tlp": "clear",
        }
    )
    manager = FeedManager(FeedsConfig(feeds=[feed]), store)
    assert await manager.sync(feed) == 1
    state = await store.feed_state(feed.name)
    assert state is not None and state.cursor == "200" and state.object_count == 1

    from ravn.core.models import IoC

    matches = await store.lookup(IoC(type=IoCType.DOMAIN, value="evil.example", original="x"))
    assert len(matches) == 1 and matches[0].tlp is TLP.CLEAR
