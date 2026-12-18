"""The `ravn` entrypoint: the HTTP API and housekeeping (ADR-0008).

Run it with no arguments to serve, or with `--check` to validate the environment and the
lookup files and exit. `--check` is what CI runs.
"""

from __future__ import annotations

import asyncio
import contextlib
import sys

import uvicorn

from ravn import __version__
from ravn.adapters.api import create_app
from ravn.config import Settings, load_settings
from ravn.logging import get_logger, parse_level, setup_logging
from ravn.services import ConfigError, Services, build_services, load_and_validate_lookups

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


def _check(settings: Settings) -> None:
    """Validate the configuration without starting anything (CI and operators)."""
    try:
        parse_level(settings.log_level)
        functions = load_and_validate_lookups(settings)
        from ravn.core.providers import load_providers, validate_providers

        providers = load_providers(settings.provider_dirs())
        problems = validate_providers(providers)
        if problems:
            raise ConfigError("\n".join(problems))
    except (ConfigError, ValueError) as exc:
        raise SystemExit(f"configuration error: {exc}") from exc
    if settings.api_token is None and settings.admin_secret is None:
        print(
            "warning: neither RAVN_API_TOKEN nor RAVN_ADMIN_SECRET is set; every /v1 and /mcp"
            " call is refused until a token is created"
        )
    if settings.admin_secret is None:
        print("warning: RAVN_ADMIN_SECRET is not set; the /v1/tokens endpoints refuse every call")
    if settings.bot_signing_key is None:
        print(
            "warning: RAVN_BOT_SIGNING_KEY is not set; a new ML-DSA-65 pair will be generated and"
            " persisted under RAVN_DATA_DIR on start (bot tokens/webhooks, ADR-0026)"
        )
    if settings.callback_master_secret is None:
        print(
            "warning: RAVN_CALLBACK_MASTER_SECRET is not set; calls that register a"
            " callback_url are refused (ADR-0022)"
        )
    if settings.redis_url is not None:
        # No URL printed: it may embed a password (NFR-SEC-01).
        print(f"redis: task event log enabled (key prefix {settings.redis_key_prefix!r})")
    else:
        print(
            "warning: RAVN_REDIS_URL is not set; the task event log falls back to the SQLite"
            " task_events table (ADR-0015)"
        )
    print(f"ok: {len(functions)} lookup functions, {len(providers)} providers")


async def _housekeeping(services: Services) -> None:
    while True:
        await asyncio.sleep(3600)
        with contextlib.suppress(Exception):
            await services.cache.purge()
            await services.tasks.purge()


async def _serve(settings: Settings) -> None:
    services = build_services(settings)
    if settings.api_token is None and settings.admin_secret is None:
        log.warning(
            "neither RAVN_API_TOKEN nor RAVN_ADMIN_SECRET is set: the API and the MCP endpoint"
            " refuse every call"
        )
    if services.event_log is not None and services.redis_client is not None:
        # Connect at startup so a bad RAVN_REDIS_URL is visible immediately; a failed
        # ping only warns — events then fall back to being lost until Redis returns (ADR-0015).
        try:
            reachable = await services.redis_client.ping()
        except Exception:
            reachable = False
        if reachable:
            log.notice(
                "redis connected: task event log",
                extra={"key_prefix": settings.redis_key_prefix},
            )
        else:
            log.warning(
                "redis is not reachable; event log writes are lost until Redis returns (ADR-0015)"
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
        asyncio.create_task(_housekeeping(services), name="housekeeping"),
    ]
    log.notice(
        "ravn started",
        extra={
            "version": __version__,
            "lookups": len(services.lookups),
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
