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
from ravn.core.tasks import TaskDef
from ravn.intel.feeds import load_feeds
from ravn.logging import get_logger, parse_level, setup_logging
from ravn.providers import PROVIDERS
from ravn.services import ConfigError, Services, build_services, load_and_validate_tasks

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


def _provider_ready(cls: type, settings: Settings) -> tuple[bool, str]:
    """(enabled, why) for one provider class, without building it."""
    missing = cls.missing_settings_for(settings)  # type: ignore[attr-defined]
    if missing:
        return False, "set " + ", ".join(missing)
    credential = cls.credential_attr  # type: ignore[attr-defined]
    if credential is not None and getattr(settings, credential) is None:
        return True, f"free tier (no {cls.credential_env()})"  # type: ignore[attr-defined]
    return True, "ready"


def _provider_report(settings: Settings, tasks: dict[str, TaskDef]) -> list[str]:
    """Which sources the configuration actually enables, and which tasks end up empty."""
    states = {name: _provider_ready(cls, settings) for name, cls in PROVIDERS.items()}
    enabled = sum(1 for ready, _ in states.values() if ready)
    lines = [f"providers: {enabled} of {len(states)} enabled"]
    for name in sorted(states):
        ready, why = states[name]
        lines.append(f"  {'on ' if ready else 'off'} {name:<22} {why}")
    for task in sorted(tasks.values(), key=lambda item: item.name):
        used = [ref.name for ref in task.providers if ref.name in states]
        if used and not any(states[name][0] for name in used):
            lines.append(
                f"warning: task {task.name} has no enabled provider: it will answer with skipped rows only"
            )
    return lines


def _check(settings: Settings) -> None:
    """Validate the configuration without starting anything (CI and operators)."""
    try:
        parse_level(settings.log_level)
        tasks = load_and_validate_tasks(settings)
        feeds = load_feeds(settings.config_dir / "feeds.yaml")
    except (ConfigError, ValueError) as exc:
        raise SystemExit(f"configuration error: {exc}") from exc
    if settings.api_token is None:
        print("warning: RAVN_API_TOKEN is not set; the REST API refuses every /v1 call")
    print(f"ok: {len(tasks)} tasks, {len(feeds.feeds)} feeds")
    for line in _provider_report(settings, tasks):
        print(line)


async def _housekeeping(services: Services) -> None:
    while True:
        await asyncio.sleep(3600)
        with contextlib.suppress(Exception):
            await services.cache.purge_expired()
            await services.results.purge()


async def _serve(settings: Settings) -> None:
    services = build_services(settings)
    if settings.api_token is None:
        log.warning("RAVN_API_TOKEN is not set: the REST API refuses every /v1 call")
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
    log.notice(
        "ravn started",
        extra={
            "version": __version__,
            "tasks": len(services.tasks),
            "providers": len(services.providers),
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
