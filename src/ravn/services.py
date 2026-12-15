"""Builds and wires every component from Settings. Used by the server entrypoint and tests."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

import httpx
from redis.asyncio import Redis

from ravn import USER_AGENT
from ravn.config import Settings
from ravn.core.cache import Cache, ReplyCache
from ravn.core.db import Database
from ravn.core.engine import Engine
from ravn.core.events import EventLog
from ravn.core.jobs import TaskRunner, TaskStore
from ravn.core.lookups import LookupSet, load_lookups, validate_lookups
from ravn.core.stores import ResultStore
from ravn.core.subscribers import (
    Publisher,
    SubscriberDef,
    load_subscribers,
    subscriber_secret_names,
    validate_subscribers,
)
from ravn.health import HealthChecker
from ravn.intel.feeds import FeedManager, load_feeds
from ravn.intel.store import IntelStore
from ravn.logging import REDACTOR
from ravn.providers import build_providers, provider_info
from ravn.providers.base import BaseProvider
from ravn.util import read_secret, utcnow


class ConfigError(ValueError):
    pass


@dataclass
class Services:
    settings: Settings
    db: Database
    http: httpx.AsyncClient
    cache: Cache
    reply_cache: ReplyCache | None
    """The persistent reply cache; None when RAVN_REDIS_URL is not set."""

    event_log: EventLog | None
    """The Redis task event log; None when RAVN_REDIS_URL is not set, in which case the
    event log falls back to the SQLite `task_events` table. Shares the reply cache's
    Redis client (ADR-0015)."""

    store: IntelStore
    providers: dict[str, BaseProvider]
    lookups: LookupSet
    results: ResultStore
    tasks: TaskStore
    runner: TaskRunner
    publisher: Publisher
    engine: Engine
    feeds: FeedManager
    health: HealthChecker
    started_at: datetime

    async def aclose(self) -> None:
        self.runner.cancel()
        await self.runner.drain()
        for provider in self.providers.values():
            await provider.aclose()
        if self.reply_cache is not None:
            # Closes the shared Redis client the event log uses too (ADR-0015).
            await self.reply_cache.aclose()
        await self.http.aclose()
        self.db.close()


def load_and_validate_lookups(settings: Settings) -> LookupSet:
    functions = load_lookups(settings.lookup_dirs())
    problems = validate_lookups(functions, provider_info())
    if problems:
        raise ConfigError("\n".join(problems))
    return functions


def load_and_validate_subscribers(settings: Settings) -> dict[str, SubscriberDef]:
    subscribers = load_subscribers(settings.subscribers_file)
    problems = validate_subscribers(subscribers)
    if problems:
        raise ConfigError("\n".join(problems))
    return subscribers


def build_services(
    settings: Settings,
    *,
    database: Path | str | None = None,
    redis_client: Redis | None = None,
) -> Services:
    """Wire everything. `redis_client` is for tests; normally the client comes from
    RAVN_REDIS_URL."""
    REDACTOR.add(*settings.secret_values())
    functions = load_and_validate_lookups(settings)
    subscribers = load_and_validate_subscribers(settings)
    # The alerting sinks read their secrets (webhook URLs, tokens, passwords) from these
    # variables; redact the values from logs (NFR-SEC-01).
    alert_secrets = {
        name: value for name in subscriber_secret_names(subscribers) if (value := read_secret(name))
    }
    REDACTOR.add(*alert_secrets.values())
    db = Database(database if database is not None else settings.database_path)
    http = httpx.AsyncClient(
        timeout=httpx.Timeout(settings.provider_timeout_seconds),
        follow_redirects=False,  # a redirect could leave the provider allowlist
        headers={"User-Agent": USER_AGENT},
    )
    cache = Cache(db)
    reply_cache: ReplyCache | None = None
    event_log: EventLog | None = None
    if settings.redis_url is not None:
        client = redis_client or Redis.from_url(
            settings.redis_url.get_secret_value(), decode_responses=True
        )
        # One client for both Redis consumers: the reply cache and the event log (ADR-0015).
        # Without Redis, TaskStore falls back to the SQLite task_events table.
        reply_cache = ReplyCache(client, prefix=settings.redis_key_prefix)
        event_log = EventLog(
            client,
            prefix=settings.redis_key_prefix,
            retention=settings.result_retention,
        )
    store = IntelStore(db)
    providers = build_providers(settings, http, cache=cache, store=store)
    results = ResultStore(db, settings.result_retention)
    tasks = TaskStore(db, event_log, settings.result_retention, settings.result_retention)
    publisher = Publisher(subscribers, http, secrets=alert_secrets)
    engine = Engine(settings, functions, providers, results, reply_cache=reply_cache)
    runner = TaskRunner(settings, functions, engine, tasks, publisher)
    feeds = FeedManager(load_feeds(settings.config_dir / "feeds.yaml"), store)
    return Services(
        settings=settings,
        db=db,
        http=http,
        cache=cache,
        reply_cache=reply_cache,
        event_log=event_log,
        store=store,
        providers=providers,
        lookups=functions,
        results=results,
        tasks=tasks,
        runner=runner,
        publisher=publisher,
        engine=engine,
        feeds=feeds,
        health=HealthChecker(settings, providers),
        started_at=utcnow(),
    )
