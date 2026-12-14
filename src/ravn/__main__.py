"""The `ravn` entrypoint: the HTTP API, the feed poller and housekeeping (ADR-0008).

Run it with no arguments to serve, or with `--check` to validate the environment, the task
files and `feeds.yaml` and exit. `--check` is what CI runs.
"""

from __future__ import annotations

import asyncio
import contextlib
import sys

import uvicorn

from ravn import __version__
from ravn.adapters.api import create_app
from ravn.config import Settings, load_settings
from ravn.core.lookups import LookupSet
from ravn.intel.feeds import load_feeds
from ravn.logging import get_logger, parse_level, setup_logging
from ravn.providers import PROVIDERS
from ravn.providers.base import BaseProvider
from ravn.services import (
    ConfigError,
    Services,
    build_services,
    load_and_validate_lookups,
    load_and_validate_subscribers,
)

log = get_logger(__name__)


def _settings() -> Settings:
    settings = load_settings()
    setup_logging(
        parse_level(settings.log_level),
        log_file=settings.log_file,
        max_bytes=settings.log_file_max_bytes,
        backup_count=settings.log_file_backup_count,
        stdout_format=settings.log_stdout_format,
    )
    return settings


def _provider_ready(cls: type[BaseProvider], settings: Settings) -> tuple[bool, str]:
    """(enabled, why) for one provider class, without building it."""
    missing = cls.missing_settings_for(settings)
    if missing:
        return False, "set " + ", ".join(missing)
    credential = cls.credential_attr
    if credential is not None and getattr(settings, credential) is None:
        return True, f"free tier (no RAVN_{credential.upper()})"
    return True, "ready"


def _provider_report(settings: Settings, functions: LookupSet) -> list[str]:
    """Which sources the configuration actually enables, and which lookups end up empty."""
    states = {name: _provider_ready(cls, settings) for name, cls in PROVIDERS.items()}
    enabled = sum(1 for ready, _ in states.values() if ready)
    lines = [f"providers: {enabled} of {len(states)} enabled"]
    for name in sorted(states):
        ready, why = states[name]
        lines.append(f"  {'on ' if ready else 'off'} {name:<22} {why}")
    for definition in sorted(functions, key=lambda item: (item.kind, item.name)):
        refs = [*definition.providers, *definition.submit]
        used = [ref.name for ref in refs if ref.name in states]
        if used and not any(states[name][0] for name in used):
            lines.append(
                f"warning: {definition.kind} {definition.name} has no enabled provider;"
                " every row will be skipped"
            )
    return lines


def _check(settings: Settings) -> None:
    """Validate the configuration without starting anything (CI and operators)."""
    try:
        parse_level(settings.log_level)
        functions = load_and_validate_lookups(settings)
        subscribers = load_and_validate_subscribers(settings)
        feeds = load_feeds(settings.config_dir / "feeds.yaml")
    except (ConfigError, ValueError) as exc:
        raise SystemExit(f"configuration error: {exc}") from exc
    if settings.api_token is None:
        print("warning: RAVN_API_TOKEN is not set; the API and the MCP endpoint refuse every call")
    if settings.redis_url is not None:
        # No URL printed: it may embed a password (NFR-SEC-01).
        print(
            f"redis: reply cache and task event log enabled (key prefix"
            f" {settings.redis_key_prefix!r}, ttl {settings.cache_ttl},"
            f" error ttl {settings.cache_error_ttl})"
        )
    else:
        print(
            "warning: RAVN_REDIS_URL is not set; only the per-provider SQLite cache runs and"
            " the task event log falls back to the SQLite task_events table (ADR-0015)"
        )
    print(
        f"ok: {len(functions)} lookup functions, {len(subscribers)} subscribers,"
        f" {len(feeds.feeds)} feeds"
    )
    for line in _provider_report(settings, functions):
        print(line)


async def _housekeeping(services: Services) -> None:
    while True:
        await asyncio.sleep(3600)
        with contextlib.suppress(Exception):
            await services.cache.purge_expired()
            await services.results.purge()
            await services.tasks.purge()


async def _serve(settings: Settings) -> None:
    services = build_services(settings)
    if settings.api_token is None:
        log.warning("RAVN_API_TOKEN is not set: the API and the MCP endpoint refuse every call")
    if services.reply_cache is not None:
        # Connect at startup so a bad RAVN_REDIS_URL is visible immediately; a failed
        # ping only warns — lookups then degrade to cache misses and events are lost
        # (FR-ENG-14, ADR-0015).
        if await services.reply_cache.ping():
            log.notice(
                "redis connected: reply cache and task event log",
                extra={"key_prefix": settings.redis_key_prefix, "ttl": str(settings.cache_ttl)},
            )
        else:
            log.warning(
                "redis is not reachable; running without the persistent reply cache,"
                " and event log writes are lost until Redis returns (ADR-0015)"
            )
    else:
        log.warning(
            "RAVN_REDIS_URL is not set: the task event log falls back to the SQLite"
            " task_events table (ADR-0015)"
        )
    server = uvicorn.Server(
        uvicorn.Config(
            create_app(services),
            host=settings.api_host,
            port=settings.api_port,
            log_config=None,
            access_log=False,
            server_header=False,
        )
    )
    api = asyncio.create_task(server.serve(), name="api")
    jobs = [
        api,
        asyncio.create_task(services.feeds.run_forever(), name="feeds"),
        asyncio.create_task(_housekeeping(services), name="housekeeping"),
    ]
    if services.health.enabled:
        jobs.append(asyncio.create_task(services.health.run_forever(), name="health"))
    else:
        log.notice("reachability check is off (RAVN_HEALTH_CHECK_INTERVAL=0)")
    log.notice(
        "ravn started",
        extra={
            "version": __version__,
            "lookups": len(services.lookups),
            "providers": len(services.providers),
            "probe_endpoints": len(services.health.endpoints),
        },
    )
    try:
        await api
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # the API is the component whose death matters
        log.critical("component stopped", extra={"component": "api"}, exc_info=exc)
    finally:
        for job in jobs:
            job.cancel()
        with contextlib.suppress(Exception):
            await asyncio.gather(*jobs, return_exceptions=True)
        await services.aclose()
        log.notice("ravn stopped")


def main() -> None:
    settings = _settings()
    if "--check" in sys.argv[1:]:
        _check(settings)
        return
    asyncio.run(_serve(settings))


if __name__ == "__main__":
    main()
