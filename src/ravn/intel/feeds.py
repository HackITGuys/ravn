"""Feeds that fill the local intel store: feeds.yaml, sync and scheduling (ADR-0004)."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Literal, Self

import httpx
import yaml
from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, model_validator

from ravn import USER_AGENT
from ravn.intel import misp, stix, taxii
from ravn.intel.store import IntelStore
from ravn.intel.tlp import TLPValue
from ravn.logging import get_logger
from ravn.util import parse_duration, read_secret, utcnow

log = get_logger(__name__)

FEED_MAX_OBJECTS = 500_000
Duration = Annotated[timedelta, BeforeValidator(parse_duration)]


class FeedAuth(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: Literal["basic", "bearer"]
    username_env: str | None = None
    password_env: str | None = None
    token_env: str | None = None


class FeedDef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, pattern=r"^[A-Za-z0-9_.:-]+$")
    type: Literal["taxii21", "misp_feed", "misp_api"]
    url: str = Field(pattern=r"^https?://")
    collection: str | None = None
    auth: FeedAuth | None = None
    filters: dict[str, object] = {}
    purpose: Literal["indicators", "attack"] = "indicators"
    interval: Duration
    default_tlp: TLPValue
    max_age: Duration = timedelta(days=90)
    verify_tls: bool = True

    @model_validator(mode="after")
    def _check(self) -> Self:
        if self.type == "taxii21" and not self.collection:
            raise ValueError(f"feed {self.name!r}: taxii21 feeds need a collection")
        if self.type == "misp_api" and not (self.auth and self.auth.token_env):
            raise ValueError(f"feed {self.name!r}: misp_api feeds need auth.token_env")
        if self.purpose == "attack" and self.type != "taxii21":
            raise ValueError(f"feed {self.name!r}: purpose attack needs a taxii21 feed")
        if self.interval < timedelta(minutes=5):
            raise ValueError(f"feed {self.name!r}: interval must be at least 5m")
        return self


class FeedsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    feeds: list[FeedDef] = []

    @model_validator(mode="after")
    def _unique(self) -> Self:
        names = [f.name for f in self.feeds]
        if len(names) != len(set(names)):
            raise ValueError("feed names must be unique")
        return self


def load_feeds(path: Path) -> FeedsConfig:
    if not path.is_file():
        return FeedsConfig()
    return FeedsConfig.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")) or {})


class FeedManager:
    def __init__(self, config: FeedsConfig, store: IntelStore) -> None:
        self.config = config
        self.store = store
        self._by_name = {feed.name: feed for feed in config.feeds}

    def feed(self, name: str) -> FeedDef | None:
        return self._by_name.get(name)

    async def sync(self, feed: FeedDef) -> int:
        """Sync one feed now; records the outcome in feed_state and re-raises failures."""
        try:
            count, cursor = await self._sync(feed)
        except Exception as exc:
            await self.store.set_feed_state(
                feed.name,
                cursor=None,
                object_count=await self.store.count_indicators(feed.name),
                error=f"{type(exc).__name__}: {exc}"[:500],
            )
            raise
        await self.store.expire(feed.name, feed.max_age)
        total = count if feed.purpose == "attack" else await self.store.count_indicators(feed.name)
        await self.store.set_feed_state(feed.name, cursor=cursor, object_count=total, error=None)
        log.notice("feed synced", extra={"feed": feed.name, "objects": count})
        return count

    async def _sync(self, feed: FeedDef) -> tuple[int, str | None]:
        state = await self.store.feed_state(feed.name)
        if feed.type == "taxii21":
            return await self._sync_taxii(feed, state.cursor if state else None)
        async with httpx.AsyncClient(
            verify=feed.verify_tls,
            follow_redirects=False,
            timeout=60,
            headers={"User-Agent": USER_AGENT},
        ) as client:
            if feed.type == "misp_feed":
                since = int(state.cursor) if state and state.cursor else 0
                indicators, cursor = await misp.sync_misp_feed(
                    client, feed.url, feed=feed.name, default_tlp=feed.default_tlp, since=since
                )
                await self.store.upsert_indicators(indicators)
                return len(indicators), str(cursor)
            token = read_secret(feed.auth.token_env) if feed.auth and feed.auth.token_env else None
            if not token:
                raise ValueError(f"feed {feed.name}: the API key variable is not set")
            indicators = await misp.sync_misp_api(
                client,
                feed.url,
                token,
                feed=feed.name,
                default_tlp=feed.default_tlp,
                filters=feed.filters,
            )
            await self.store.upsert_indicators(indicators)
            return len(indicators), None

    async def _sync_taxii(self, feed: FeedDef, cursor: str | None) -> tuple[int, str | None]:
        auth = feed.auth
        started = utcnow().isoformat(timespec="milliseconds").replace("+00:00", "Z")
        incremental = feed.purpose == "indicators"
        objects = await asyncio.to_thread(
            taxii.fetch_objects,
            feed.url,
            str(feed.collection),
            user=read_secret(auth.username_env) if auth and auth.username_env else None,
            password=read_secret(auth.password_env) if auth and auth.password_env else None,
            token=read_secret(auth.token_env) if auth and auth.token_env else None,
            added_after=cursor if incremental else None,
            verify=feed.verify_tls,
            max_objects=FEED_MAX_OBJECTS,
        )
        parsed = stix.parse_objects(
            objects, feed=feed.name, default_tlp=feed.default_tlp, max_objects=FEED_MAX_OBJECTS
        )
        if feed.purpose == "attack":
            return await self.store.replace_objects(feed.name, parsed.objects), started
        await self.store.upsert_indicators(parsed.indicators)
        return len(parsed.indicators), started

    async def run_forever(self) -> None:
        """Sync every feed on its interval until cancelled."""
        if not self.config.feeds:
            return
        await asyncio.gather(*(self._loop(feed) for feed in self.config.feeds))

    async def _loop(self, feed: FeedDef) -> None:
        while True:
            try:
                await self.sync(feed)
            except Exception:
                log.error("feed sync failed", extra={"feed": feed.name}, exc_info=True)
            await asyncio.sleep(feed.interval.total_seconds())
