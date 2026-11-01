"""Builds and wires every component from Settings. Used by `ravn run`, the CLI and tests."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import httpx

from ravn import USER_AGENT
from ravn.config import Settings
from ravn.core.access import AccessPolicy, load_teams
from ravn.core.cache import Cache
from ravn.core.db import Database
from ravn.core.engine import Engine
from ravn.core.stores import PreferenceStore, ResultStore
from ravn.core.tasks import TaskDef, load_tasks, validate_tasks
from ravn.intel.feeds import FeedManager, load_feeds
from ravn.intel.store import IntelStore
from ravn.logging import REDACTOR
from ravn.providers import build_providers, provider_info
from ravn.providers.base import BaseProvider


class ConfigError(ValueError):
    pass


@dataclass
class Services:
    settings: Settings
    db: Database
    http: httpx.AsyncClient
    cache: Cache
    store: IntelStore
    providers: dict[str, BaseProvider]
    tasks: dict[str, TaskDef]
    policy: AccessPolicy
    results: ResultStore
    prefs: PreferenceStore
    engine: Engine
    feeds: FeedManager

    async def aclose(self) -> None:
        for provider in self.providers.values():
            await provider.aclose()
        await self.http.aclose()
        self.db.close()


def load_and_validate_tasks(settings: Settings) -> dict[str, TaskDef]:
    tasks = load_tasks(settings.task_dirs())
    problems = validate_tasks(tasks, provider_info())
    if problems:
        raise ConfigError("\n".join(problems))
    return tasks


def build_services(settings: Settings, *, database: Path | str | None = None) -> Services:
    REDACTOR.add(*settings.secret_values())
    tasks = load_and_validate_tasks(settings)
    policy = AccessPolicy(load_teams(settings.config_dir / "teams.yaml"))
    REDACTOR.add(*policy.secret_values())
    db = Database(database if database is not None else settings.database_path)
    http = httpx.AsyncClient(
        timeout=httpx.Timeout(settings.provider_timeout_seconds),
        follow_redirects=False,  # a redirect could leave the provider allowlist
        headers={"User-Agent": USER_AGENT},
    )
    cache = Cache(db)
    store = IntelStore(db)
    providers = build_providers(settings, http, cache=cache, store=store)
    results = ResultStore(db, settings.result_retention)
    engine = Engine(settings, tasks, providers, policy, results)
    feeds = FeedManager(load_feeds(settings.config_dir / "feeds.yaml"), store)
    return Services(
        settings=settings,
        db=db,
        http=http,
        cache=cache,
        store=store,
        providers=providers,
        tasks=tasks,
        policy=policy,
        results=results,
        prefs=PreferenceStore(db),
        engine=engine,
        feeds=feeds,
    )
