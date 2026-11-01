"""The `ravn` command (docs/architecture.md §2)."""

from __future__ import annotations

import asyncio
import contextlib
import sys
from collections.abc import Coroutine
from typing import Any

import click

from ravn import __version__
from ravn.config import Settings, load_settings
from ravn.core.access import OPERATOR_TEAM
from ravn.core.engine import TaskRefusedError
from ravn.core.ioc import IoCError
from ravn.core.models import Request, TaskResult
from ravn.logging import get_logger, parse_level, setup_logging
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


def _run[T](coro: Coroutine[Any, Any, T]) -> T:
    try:
        return asyncio.run(coro)
    except ConfigError as exc:
        raise click.ClickException(f"configuration error:\n{exc}") from exc


@click.group()
@click.version_option(__version__, prog_name="ravn")
def main() -> None:
    """Ravn: HackITGuys threat-intelligence enrichment bot."""
    for stream in (sys.stdout, sys.stderr):  # e.g. a Windows console that cannot show emoji
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="replace")


@main.command()
def run() -> None:
    """Run everything enabled in the configuration (Discord, API, feeds)."""
    settings = _settings()
    _run(_serve(settings))


async def _serve(settings: Settings) -> None:
    import uvicorn

    from ravn.adapters.api import create_app

    services = build_services(settings)
    bot = None
    if settings.discord_enabled and settings.discord_token is not None:
        from ravn.adapters.discord.bot import RavnBot

        bot = RavnBot(services)
    elif settings.discord_enabled:
        log.warning("Discord is enabled but RAVN_DISCORD_TOKEN is not set")
    if settings.mcp_enabled:
        log.warning("RAVN_MCP_ENABLED is set, but the MCP server is not implemented yet")

    app = create_app(services, readiness=(lambda: bot.is_ready()) if bot else None)
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host=settings.api_host,
            port=settings.api_port,
            log_config=None,
            access_log=False,
            server_header=False,
        )
    )
    jobs = [
        asyncio.create_task(server.serve(), name="api"),
        asyncio.create_task(services.feeds.run_forever(), name="feeds"),
        asyncio.create_task(_housekeeping(services), name="housekeeping"),
    ]
    if bot is not None and settings.discord_token is not None:
        jobs.append(
            asyncio.create_task(
                bot.start(settings.discord_token.get_secret_value()), name="discord"
            )
        )
    log.notice(
        "ravn started",
        extra={
            "version": __version__,
            "tasks": len(services.tasks),
            "providers": len(services.providers),
        },
    )
    try:
        done, _ = await asyncio.wait([jobs[0], *jobs[3:]], return_when=asyncio.FIRST_COMPLETED)
        for job in done:
            if job.exception() is not None:
                log.critical(
                    "component stopped",
                    extra={"component": job.get_name()},
                    exc_info=job.exception(),
                )
    finally:
        for job in jobs:
            job.cancel()
        if bot is not None:
            await bot.close()
        await services.aclose()
        log.notice("ravn stopped")


async def _housekeeping(services: Services) -> None:
    while True:
        await asyncio.sleep(3600)
        with contextlib.suppress(Exception):
            await services.cache.purge_expired()
            await services.results.purge()


@main.command()
@click.argument("task")
@click.argument("value")
@click.option("--json", "as_json", is_flag=True, help="Print the full result as JSON.")
@click.option("--team", default=None, help="Run as this team (default: all tasks).")
@click.option("--tlp", default=None, help="TLP label of the query, e.g. amber.")
def lookup(task: str, value: str, as_json: bool, team: str | None, tlp: str | None) -> None:
    """Run one task, e.g. `ravn lookup ip 1.2.3.4`, or `ravn lookup extract "text"`."""
    settings = _settings()
    _run(_lookup(settings, task, value, as_json, team, tlp))


async def _lookup(
    settings: Settings,
    task: str,
    value: str,
    as_json: bool,
    team_name: str | None,
    tlp: str | None,
) -> None:
    from ravn.adapters.text import render_text

    services = build_services(settings)
    try:
        team = services.policy.team(team_name or OPERATOR_TEAM)
        if team is None:
            raise click.ClickException(f"unknown team {team_name!r}")
        request = Request(
            platform="cli",
            user_id="cli",
            team=team.name,
            task=task,
            locale=settings.default_locale,
            query_tlp=services.engine.query_tlp(team, tlp),
        )
        results: list[TaskResult]
        try:
            if task == "extract":
                results = (await services.engine.extract(request, value)).results
            else:
                results = [await services.engine.run(request, value)]
        except (TaskRefusedError, IoCError) as exc:
            raise click.ClickException(exc.msgid.format(**exc.params)) from exc
        for result in results:
            if as_json:
                click.echo(result.model_dump_json(indent=2))
            else:
                click.echo(render_text(result))
    finally:
        await services.aclose()


@main.group()
def feeds() -> None:
    """Intel feeds (feeds.yaml)."""


@feeds.command("sync")
@click.argument("name", required=False)
def feeds_sync(name: str | None) -> None:
    """Sync one feed, or all feeds, now."""
    settings = _settings()
    _run(_feeds_sync(settings, name))


async def _feeds_sync(settings: Settings, name: str | None) -> None:
    services = build_services(settings)
    try:
        selected = [f for f in services.feeds.config.feeds if name in (None, f.name)]
        if not selected:
            raise click.ClickException(f"no feed named {name!r}" if name else "no feeds")
        for feed in selected:
            count = await services.feeds.sync(feed)
            click.echo(f"{feed.name}: {count} objects")
    finally:
        await services.aclose()


@main.command("check-config")
def check_config() -> None:
    """Validate settings, teams.yaml, feeds.yaml and task files, then exit."""
    from ravn.core.access import load_teams
    from ravn.intel.feeds import load_feeds

    try:
        settings = load_settings()
        parse_level(settings.log_level)
        tasks = load_and_validate_tasks(settings)
        teams = load_teams(settings.config_dir / "teams.yaml")
        feeds_config = load_feeds(settings.config_dir / "feeds.yaml")
    except (ConfigError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    known = set(tasks) | {"extract", "export", "import", "feeds", "language", "status", "help"}
    for team in teams.teams:
        unknown = set(team.tasks) - known - {"*"}
        if unknown:
            raise click.ClickException(f"team {team.name!r}: unknown tasks {sorted(unknown)}")
    click.echo(f"ok: {len(tasks)} tasks, {len(teams.teams)} teams, {len(feeds_config.feeds)} feeds")


@main.group()
def i18n() -> None:
    """Translation catalogs."""


@i18n.command("extract")
def i18n_extract() -> None:
    """Refresh messages.pot from the sources and task files."""
    from ravn.i18n import catalog

    count = catalog.extract(load_and_validate_tasks(load_settings()).values())
    click.echo(f"{count} messages in {catalog.TEMPLATE}")


@i18n.command("check")
def i18n_check() -> None:
    """Fail when messages.pot is out of date (used in CI, FR-I18N-01)."""
    from ravn.i18n import catalog

    diff = catalog.check(load_and_validate_tasks(load_settings()).values())
    if diff:
        for msgid, context in sorted(diff, key=str):
            click.echo(f"  {context + ': ' if context else ''}{msgid}", err=True)
        raise click.ClickException("messages.pot is out of date; run `ravn i18n extract`")
    click.echo("messages.pot is up to date")


@i18n.command("update")
def i18n_update() -> None:
    """Merge messages.pot into every locale catalog."""
    from ravn.i18n import catalog

    for path in catalog.update():
        click.echo(f"updated {path}")


@i18n.command("init")
@click.argument("locale")
def i18n_init(locale: str) -> None:
    """Create a new, empty catalog for LOCALE (e.g. de)."""
    from ravn.i18n import catalog

    click.echo(f"created {catalog.init(locale)}")


@i18n.command("compile")
def i18n_compile() -> None:
    """Write .mo files (optional: Ravn reads the .po files directly)."""
    from ravn.i18n import catalog

    for path in catalog.compile_all():
        click.echo(f"wrote {path}")


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
