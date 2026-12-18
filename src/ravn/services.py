"""Builds and wires every component from Settings. Used by the server entrypoint and tests."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
from redis.asyncio import Redis

from ravn import USER_AGENT, __version__
from ravn.config import Settings
from ravn.core.botcreds import BotCredentialStore
from ravn.core.callbacks import CallbackDelivery
from ravn.core.db import Database
from ravn.core.engine import Engine
from ravn.core.events import EventLog
from ravn.core.jobs import TaskRunner, TaskStore
from ravn.core.keys import SigningKeys, load_or_generate
from ravn.core.lookups import LookupSet, load_lookups, validate_lookups
from ravn.core.providers import ProviderClient, ProviderSet, load_providers, validate_providers
from ravn.core.stores import LookupCache
from ravn.core.tokens import TokenStore
from ravn.logging import REDACTOR
from ravn.util import utcnow


class ConfigError(ValueError):
    pass


@dataclass
class Services:
    settings: Settings
    db: Database
    http: httpx.AsyncClient
    event_log: EventLog | None
    """The Redis task event log; None when RAVN_REDIS_URL is not set, in which case the
    event log falls back to the SQLite `task_events` table (ADR-0015)."""

    redis_client: Redis | None
    tokens: TokenStore
    bot_keys: SigningKeys
    """The central ML-DSA-65 post-quantum pair that signs bot tokens/webhooks and verifies
    them (ADR-0026, amended by ADR-0027)."""

    bot_credentials: BotCredentialStore
    lookups: LookupSet
    providers: ProviderSet
    """The centralised intelligence providers (ADR-0028); their keys stay in env/secrets."""

    provider_client: ProviderClient
    cache: LookupCache
    """The per-indicator lookup cache (ADR-0025). Results are not stored by id anymore."""

    tasks: TaskStore
    runner: TaskRunner
    callbacks: CallbackDelivery
    engine: Engine
    started_at: datetime

    async def aclose(self) -> None:
        self.runner.cancel()
        await self.runner.drain()
        if self.redis_client is not None:
            await self.redis_client.aclose()
        await self.http.aclose()
        self.db.close()


def load_and_validate_lookups(settings: Settings) -> LookupSet:
    functions = load_lookups(settings.lookup_dirs())
    problems = validate_lookups(functions)
    if problems:
        raise ConfigError("\n".join(problems))
    return functions


def build_services(
    settings: Settings,
    *,
    database: Path | str | Database | None = None,
    redis_client: Redis | None = None,
) -> Services:
    """Wire everything. `database` and `redis_client` are for tests; normally the database path
    comes from RAVN_DATA_DIR and the client from RAVN_REDIS_URL."""
    REDACTOR.add(*settings.secret_values())
    functions = load_and_validate_lookups(settings)
    providers = load_providers(settings.provider_dirs())
    provider_problems = validate_providers(providers)
    if provider_problems:
        raise ConfigError("\n".join(provider_problems))
    db = (
        database
        if isinstance(database, Database)
        else Database(database if database is not None else settings.database_path)
    )
    http = httpx.AsyncClient(
        timeout=httpx.Timeout(settings.callback_timeout_seconds),
        follow_redirects=False,  # a redirect could leave the provider host or callback host
        headers={"User-Agent": USER_AGENT},
    )
    # Provider keys are central custody (ADR-0028): read from env//run/secrets, redacted from
    # every log line, sent only in the auth header to the provider's own https base_url.
    provider_client = ProviderClient(http)
    for definition in providers:
        REDACTOR.add(provider_client.key_for(definition))
    event_log: EventLog | None = None
    client: Redis | None = None
    if settings.redis_url is not None:
        client = redis_client or Redis.from_url(
            settings.redis_url.get_secret_value(), decode_responses=True
        )
        event_log = EventLog(
            client,
            prefix=settings.redis_key_prefix,
            retention=settings.result_retention,
        )
    tokens = TokenStore(db)
    bot_keys = load_or_generate(
        settings.data_dir,
        settings.bot_signing_key.get_secret_value() if settings.bot_signing_key else None,
    )
    REDACTOR.add(bot_keys.private_pem())
    bot_credentials = BotCredentialStore(db)
    cache = LookupCache(db, settings.result_retention)
    tasks = TaskStore(db, event_log, settings.result_retention, settings.result_retention)
    callbacks = CallbackDelivery(
        http,
        settings.callback_master_secret.get_secret_value()
        if settings.callback_master_secret
        else None,
        settings.callback_timeout_seconds,
    )
    engine = Engine(settings, functions, cache, providers, provider_client)
    runner = TaskRunner(settings, functions, engine, tasks, callbacks)
    return Services(
        settings=settings,
        db=db,
        http=http,
        event_log=event_log,
        redis_client=client,
        tokens=tokens,
        bot_keys=bot_keys,
        bot_credentials=bot_credentials,
        lookups=functions,
        providers=providers,
        provider_client=provider_client,
        cache=cache,
        tasks=tasks,
        runner=runner,
        callbacks=callbacks,
        engine=engine,
        started_at=utcnow(),
    )


def health_report(services: Services, db_ok: bool, redis_ok: bool | None) -> dict[str, Any]:
    """The open `/health` payload: status, version, uptime, database and event-log state.

    It carries no configuration and no secrets."""
    uptime = (utcnow() - services.started_at).total_seconds()
    event_log = "redis" if services.event_log is not None else "sqlite"
    status = "ok" if db_ok else "failing"
    return {
        "status": status,
        "version": __version__,
        "uptime_seconds": round(uptime, 3),
        "database": "ok" if db_ok else "unreachable",
        "event_log": event_log,
        "event_log_reachable": redis_ok,
    }
