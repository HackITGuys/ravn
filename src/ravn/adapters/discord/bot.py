"""The Discord bot: `/ravn` slash commands, a message context menu and result buttons.

No privileged intents are used. Access is resolved per interaction from the server/channel
(threads use their parent channel). Refusals and input errors are answered ephemerally
before anything is deferred, so they are never shown to the channel.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Coroutine
from typing import Any, Self

import discord
from discord import app_commands
from discord.app_commands import locale_str

from ravn.adapters.discord import render as embeds
from ravn.adapters.discord.translator import RavnTranslator
from ravn.core.access import Team
from ravn.core.engine import ExtractResult, TaskRefusedError
from ravn.core.ioc import IoCError
from ravn.core.models import PlatformContext, Request, TaskResult
from ravn.core.tasks import TaskDef
from ravn.i18n import (
    CTX_COMMAND_DESCRIPTION,
    N_,
    NP_,
    Translator,
    available_locales,
    get_translator,
    normalise_locale,
    resolve_locale,
)
from ravn.intel import misp, stix
from ravn.intel.store import StoredIndicator
from ravn.intel.tlp import TLP
from ravn.logging import get_logger
from ravn.services import Services
from ravn.util import JSONLimitError, load_json_limited

log = get_logger(__name__)

PLATFORM = "discord"
CONTEXT_MENU_NAME = "Ravn: extract & enrich"
NONE = discord.AllowedMentions.none()
TLP_CHOICES = [app_commands.Choice(name=t.label, value=t.value) for t in TLP]
LANGUAGE_NAMES = {"en": "English", "nb": "Norsk bokmål", "es": "Español"}

_TASK_HELP = NP_("discord:option-description", "The indicator to look up")
_TLP_HELP = NP_("discord:option-description", "TLP label of your question (default: the team's)")


class ResultButton(
    discord.ui.DynamicItem[discord.ui.Button[discord.ui.View]],
    template=r"ravn:(?P<action>lang|json|stix):(?P<id>[0-9a-f-]{36})",
):
    """Stateless result buttons: they survive restarts because results are in the database."""

    def __init__(self, action: str, result_id: str, label: str = "…") -> None:
        super().__init__(
            discord.ui.Button(
                label=label,
                style=discord.ButtonStyle.secondary,
                custom_id=f"ravn:{action}:{result_id}",
            )
        )
        self.action = action
        self.result_id = result_id

    @classmethod
    async def from_custom_id(
        cls,
        interaction: discord.Interaction[discord.Client],
        item: discord.ui.Item[Any],
        match: re.Match[str],
        /,
    ) -> Self:
        return cls(match["action"], match["id"], getattr(item, "label", None) or "…")

    async def callback(self, interaction: discord.Interaction[discord.Client]) -> None:
        if isinstance(interaction.client, RavnBot):
            await interaction.client.handle_button(interaction, self.action, self.result_id)


def result_view(result: TaskResult, tr: Translator) -> discord.ui.View:
    view = discord.ui.View(timeout=None)
    view.add_item(ResultButton("lang", result.id, "🌐 " + tr.gettext(N_("Show in my language"))))
    view.add_item(ResultButton("json", result.id, "JSON"))
    view.add_item(ResultButton("stix", result.id, "STIX"))
    return view


def platform_context(interaction: discord.Interaction[Any]) -> PlatformContext:
    channel = interaction.channel
    parent = channel.parent_id if isinstance(channel, discord.Thread) else None
    return PlatformContext(
        guild_id=str(interaction.guild_id) if interaction.guild_id else None,
        channel_id=str(interaction.channel_id) if interaction.channel_id else None,
        parent_channel_id=str(parent) if parent else None,
        is_dm=interaction.guild_id is None,
    )


type Handler = Callable[[discord.Interaction[Any]], Awaitable[None]]


class RavnBot(discord.Client):
    def __init__(self, services: Services) -> None:
        intents = discord.Intents.none()
        intents.guilds = True  # not privileged; needed to know thread parents
        super().__init__(intents=intents, allowed_mentions=NONE)
        self.services = services
        self.tree = app_commands.CommandTree(self)

    # --- setup

    async def setup_hook(self) -> None:
        await self.tree.set_translator(RavnTranslator())
        self.add_dynamic_items(ResultButton)
        self.tree.add_command(self._build_group())
        self.tree.add_command(
            app_commands.ContextMenu(name=CONTEXT_MENU_NAME, callback=self._make_context_menu())
        )
        guild_ids = self.services.settings.sync_guild_ids
        if guild_ids:
            for guild_id in guild_ids:
                guild = discord.Object(id=guild_id)
                self.tree.copy_global_to(guild=guild)
                await self.tree.sync(guild=guild)
        else:
            await self.tree.sync()
        log.notice(
            "discord commands registered",
            extra={"tasks": len(self.services.tasks), "guilds": guild_ids or "global"},
        )

    async def on_ready(self) -> None:
        log.notice("discord connected", extra={"user": str(self.user)})

    def _build_group(self) -> app_commands.Group:
        group = app_commands.Group(
            name="ravn",
            description=locale_str(NP_("discord:command-description", "Threat-intel enrichment")),
        )
        for task in self.services.tasks.values():
            group.add_command(self._task_command(task))
        for command in self._system_commands():
            group.add_command(command)
        return group

    def _task_command(self, task: TaskDef) -> app_commands.Command[Any, Any, Any]:
        bot = self

        @app_commands.describe(value=locale_str(_TASK_HELP), tlp=locale_str(_TLP_HELP))
        @app_commands.choices(tlp=TLP_CHOICES)
        async def callback(
            interaction: discord.Interaction[Any],
            value: str,
            tlp: app_commands.Choice[str] | None = None,
        ) -> None:
            await bot.handle_task(interaction, task.name, value, tlp.value if tlp else None)

        return app_commands.Command(
            name=task.name, description=locale_str(task.description), callback=callback
        )

    def _system_commands(self) -> list[app_commands.Command[Any, Any, Any]]:
        bot = self
        language_choices = [
            app_commands.Choice(name=LANGUAGE_NAMES.get(code, code), value=code)
            for code in available_locales()
        ] + [app_commands.Choice(name="Reset", value="reset")]

        @app_commands.describe(
            task=locale_str(NP_("discord:option-description", "Command to explain"))
        )
        async def help_cmd(interaction: discord.Interaction[Any], task: str | None = None) -> None:
            await bot.guarded(interaction, lambda i: bot.handle_help(i, task))

        @app_commands.describe(
            language=locale_str(
                NP_("discord:option-description", "Your language for Ravn's replies")
            )
        )
        @app_commands.choices(language=language_choices)
        async def language_cmd(
            interaction: discord.Interaction[Any], language: app_commands.Choice[str]
        ) -> None:
            await bot.guarded(interaction, lambda i: bot.handle_language(i, language.value))

        async def status_cmd(interaction: discord.Interaction[Any]) -> None:
            await bot.guarded(interaction, bot.handle_status, task="status")

        async def feeds_cmd(interaction: discord.Interaction[Any]) -> None:
            await bot.guarded(interaction, bot.handle_feeds, task="feeds")

        @app_commands.describe(
            text=locale_str(NP_("discord:option-description", "Text that contains indicators"))
        )
        async def extract_cmd(interaction: discord.Interaction[Any], text: str) -> None:
            await bot.guarded(interaction, lambda i: bot.handle_extract(i, text), task="extract")

        @app_commands.describe(
            format=locale_str(NP_("discord:option-description", "Export format")),
            result=locale_str(
                NP_("discord:option-description", "Result ID (default: your latest)")
            ),
        )
        @app_commands.choices(
            format=[app_commands.Choice(name=n, value=n) for n in ("stix", "misp", "json")]
        )
        async def export_cmd(
            interaction: discord.Interaction[Any],
            format: app_commands.Choice[str],
            result: str | None = None,
        ) -> None:
            await bot.guarded(
                interaction, lambda i: bot.handle_export(i, format.value, result), task="export"
            )

        @app_commands.describe(
            file=locale_str(
                NP_("discord:option-description", "STIX 2.1 bundle or MISP event (JSON)")
            ),
            tlp=locale_str(NP_("discord:option-description", "TLP for files without TLP markings")),
        )
        @app_commands.choices(tlp=TLP_CHOICES)
        async def import_cmd(
            interaction: discord.Interaction[Any],
            file: discord.Attachment,
            tlp: app_commands.Choice[str] | None = None,
        ) -> None:
            await bot.guarded(
                interaction,
                lambda i: bot.handle_import(i, file, tlp.value if tlp else None),
                task="import",
            )

        specs: list[tuple[str, str, Any]] = [
            (
                "help",
                NP_("discord:command-description", "What Ravn can do in this channel"),
                help_cmd,
            ),
            (
                "language",
                NP_("discord:command-description", "Choose your language for Ravn"),
                language_cmd,
            ),
            (
                "status",
                NP_("discord:command-description", "Source health, quotas and cache"),
                status_cmd,
            ),
            (
                "feeds",
                NP_("discord:command-description", "Intel feeds and their last sync"),
                feeds_cmd,
            ),
            (
                "extract",
                NP_("discord:command-description", "Find and enrich every indicator in a text"),
                extract_cmd,
            ),
            (
                "export",
                NP_("discord:command-description", "Export a result as STIX, MISP or JSON"),
                export_cmd,
            ),
            (
                "import",
                NP_("discord:command-description", "Import a STIX bundle or MISP event"),
                import_cmd,
            ),
        ]
        return [
            app_commands.Command(name=name, description=locale_str(desc), callback=cb)
            for name, desc, cb in specs
        ]

    def _make_context_menu(
        self,
    ) -> Callable[[discord.Interaction[Any], discord.Message], Coroutine[Any, Any, None]]:
        bot = self

        async def extract_message(
            interaction: discord.Interaction[Any], message: discord.Message
        ) -> None:
            text = message.content or ""
            await bot.guarded(interaction, lambda i: bot.handle_extract(i, text), task="extract")

        return extract_message

    # --- shared request handling

    def team_for(self, context: PlatformContext) -> Team | None:
        if context.is_dm:
            return None  # DMs never match a team (FR-ACC-04)
        return self.services.policy.resolve_discord(
            guild_id=context.guild_id,
            channel_id=context.channel_id,
            parent_channel_id=context.parent_channel_id,
        )

    async def locale_for(self, interaction: discord.Interaction[Any]) -> str:
        choice = await self.services.prefs.get_locale(PLATFORM, str(interaction.user.id))
        return resolve_locale(
            choice, interaction.locale.value, self.services.settings.default_locale
        )

    async def guarded(
        self, interaction: discord.Interaction[Any], handler: Handler, *, task: str | None = None
    ) -> None:
        """Access check for a system command, then run it with error handling."""
        tr = get_translator(await self.locale_for(interaction))
        if task is not None:
            team = self.team_for(platform_context(interaction))
            if not self.services.engine.allowed(team, task):
                await self._reply(
                    interaction, tr.gettext(N_("This command is not available here."))
                )
                return
        try:
            await handler(interaction)
        except Exception:
            log.exception("discord command failed", extra={"task": task})
            await self._reply(interaction, tr.gettext(N_("Something went wrong. Try again later.")))

    async def _reply(self, interaction: discord.Interaction[Any], text: str, **kwargs: Any) -> None:
        """An ephemeral plain-text reply, whether or not the interaction was answered yet."""
        if interaction.response.is_done():
            await interaction.followup.send(
                text, ephemeral=True, allowed_mentions=NONE, suppress_embeds=True, **kwargs
            )
        else:
            await interaction.response.send_message(
                text, ephemeral=True, allowed_mentions=NONE, suppress_embeds=True, **kwargs
            )

    def _request(
        self,
        interaction: discord.Interaction[Any],
        task: str,
        team: Team | None,
        locale: str,
        query_tlp: TLP,
        args: dict[str, str] | None = None,
    ) -> Request:
        return Request(
            platform=PLATFORM,
            context=platform_context(interaction),
            user_id=str(interaction.user.id),
            team=team.name if team else None,
            locale=locale,
            task=task,
            args=args or {},
            query_tlp=query_tlp,
        )

    # --- task commands

    async def handle_task(
        self, interaction: discord.Interaction[Any], task: str, value: str, tlp: str | None
    ) -> None:
        engine = self.services.engine
        locale = await self.locale_for(interaction)
        tr = get_translator(locale)
        team = self.team_for(platform_context(interaction))
        try:
            request = self._request(
                interaction, task, team, locale, engine.query_tlp(team, tlp), {"value": value}
            )
            prepared = engine.prepare(request, value)  # refusals and bad input: ephemeral
        except (TaskRefusedError, IoCError) as exc:
            await self._reply(interaction, tr.gettext(exc.msgid, **exc.params))
            return
        await interaction.response.defer(thinking=True)
        try:
            result = await engine.execute(prepared)
        except Exception:
            log.exception("task failed", extra={"task": task})
            await self._reply(interaction, tr.gettext(N_("Something went wrong. Try again later.")))
            return
        await self.send_result(interaction, result, tr)

    async def send_result(
        self, interaction: discord.Interaction[Any], result: TaskResult, tr: Translator
    ) -> None:
        embed, truncated = embeds.result_embed(result, tr)
        files = (
            [embeds.json_file(embeds.public_json(result), f"ravn-{result.id}.json")]
            if truncated
            else []
        )
        await interaction.followup.send(
            embed=embed, view=result_view(result, tr), files=files, allowed_mentions=NONE
        )
        if result.private_findings:
            await interaction.followup.send(
                embed=embeds.private_embed(result, tr), ephemeral=True, allowed_mentions=NONE
            )

    async def handle_button(
        self, interaction: discord.Interaction[Any], action: str, result_id: str
    ) -> None:
        tr = get_translator(await self.locale_for(interaction))
        team = self.team_for(platform_context(interaction))
        result = await self.services.results.get(result_id, team=team.name if team else None)
        if result is None:
            await self._reply(
                interaction, tr.gettext(N_("This result is no longer available here."))
            )
            return
        if action == "lang":
            embed, _ = embeds.result_embed(result, tr)
            await interaction.response.send_message(
                embed=embed, ephemeral=True, allowed_mentions=NONE
            )
        elif action == "json":
            await interaction.response.send_message(
                file=embeds.json_file(embeds.public_json(result), f"ravn-{result.id}.json"),
                ephemeral=True,
            )
        else:
            await interaction.response.send_message(
                file=embeds.json_file(stix.export_bundle(result), f"ravn-{result.id}.stix.json"),
                ephemeral=True,
            )

    # --- system commands

    async def handle_help(self, interaction: discord.Interaction[Any], task: str | None) -> None:
        tr = get_translator(await self.locale_for(interaction))
        team = self.team_for(platform_context(interaction))
        engine = self.services.engine
        tasks = {t.name: t for t in engine.tasks_for(team)}
        if task and task in tasks:
            t = tasks[task]
            accepts = ", ".join(a.value for a in t.accepts)
            text = (
                f"**/ravn {t.name}** — {tr.pgettext(CTX_COMMAND_DESCRIPTION, t.description)}\n"
                + tr.gettext(N_("Accepts: {kinds}"), kinds=accepts)
            )
        else:
            lines = [
                f"**/ravn {t.name}** — {tr.pgettext(CTX_COMMAND_DESCRIPTION, t.description)}"
                for t in tasks.values()
            ]
            system = [
                name
                for name in ("extract", "export", "import", "feeds", "status")
                if engine.allowed(team, name)
            ]
            if system:
                lines.append("**/ravn** " + " · ".join(system))
            lines.append("**/ravn language** · **/ravn help**")
            if team is None:
                lines.append(tr.gettext(N_("No enrichment commands are enabled in this channel.")))
            lines.append(
                tr.gettext(
                    N_(
                        "Add tlp:amber to a question to keep it away from services that "
                        "publish queries."
                    )
                )
            )
            text = "\n".join(lines)
        await self._reply(interaction, text[:2000])

    async def handle_language(self, interaction: discord.Interaction[Any], choice: str) -> None:
        user = str(interaction.user.id)
        if choice == "reset":
            await self.services.prefs.set_locale(PLATFORM, user, None)
            tr = get_translator(await self.locale_for(interaction))
            await self._reply(
                interaction, tr.gettext(N_("Ravn now follows your Discord language again."))
            )
            return
        locale = normalise_locale(choice) or "en"
        await self.services.prefs.set_locale(PLATFORM, user, locale)
        tr = get_translator(locale)
        await self._reply(
            interaction,
            tr.gettext(
                N_("Ravn replies to you in {language} from now on. Only you are affected."),
                language=LANGUAGE_NAMES.get(locale, locale),
            ),
        )

    async def handle_status(self, interaction: discord.Interaction[Any]) -> None:
        tr = get_translator(await self.locale_for(interaction))
        lines = []
        for provider in self.services.providers.values():
            if not provider.is_configured():
                state = tr.gettext(N_("not configured"))
            elif provider.circuit.state != "closed":
                state = tr.gettext(N_("paused after repeated failures"))
            else:
                state = tr.gettext(N_("ok"))
            remaining = provider.limiter.remaining_today
            quota = (
                f" · {tr.gettext(N_('{n} left today'), n=remaining)}"
                if remaining is not None
                else ""
            )
            lines.append(f"**{embeds.escape(provider.display_name)}** {state}{quota}")
        rate = self.services.cache.hit_rate
        footer = tr.gettext(
            N_("Cache hit rate: {rate}"), rate=f"{rate * 100:.0f} %" if rate is not None else "–"
        )
        embed = discord.Embed(title=tr.gettext(N_("Ravn status")), description="\n".join(lines))
        embed.set_footer(text=footer)
        await interaction.response.send_message(embed=embed, ephemeral=True, allowed_mentions=NONE)

    async def handle_feeds(self, interaction: discord.Interaction[Any]) -> None:
        tr = get_translator(await self.locale_for(interaction))
        states = {s.name: s for s in await self.services.store.feed_states()}
        lines = []
        for feed in self.services.feeds.config.feeds:
            state = states.get(feed.name)
            if state is None or state.last_sync is None:
                detail = tr.gettext(N_("not synced yet"))
            else:
                detail = tr.gettext(
                    N_("{count} objects · last sync <t:{ts}:R>"),
                    count=state.object_count,
                    ts=int(state.last_sync),
                )
                if state.last_error:
                    detail += " · " + tr.gettext(N_("last sync failed"))
            lines.append(f"**{embeds.escape(feed.name)}** ({feed.type}) — {detail}")
        text = "\n".join(lines) or tr.gettext(N_("No feeds are configured."))
        await self._reply(interaction, text[:2000])

    async def handle_extract(self, interaction: discord.Interaction[Any], text: str) -> None:
        locale = await self.locale_for(interaction)
        tr = get_translator(locale)
        team = self.team_for(platform_context(interaction))
        request = self._request(
            interaction, "extract", team, locale, self.services.engine.query_tlp(team, None)
        )
        await interaction.response.defer(thinking=True)
        extract: ExtractResult = await self.services.engine.extract(request, text)
        await interaction.followup.send(
            embed=embeds.extract_embed(extract, tr), allowed_mentions=NONE
        )
        private = [r for r in extract.results if r.private_findings][:10]
        if private:
            await interaction.followup.send(
                embeds=[embeds.private_embed(r, tr) for r in private],
                ephemeral=True,
                allowed_mentions=NONE,
            )

    async def handle_export(
        self, interaction: discord.Interaction[Any], fmt: str, result_id: str | None
    ) -> None:
        tr = get_translator(await self.locale_for(interaction))
        context = platform_context(interaction)
        team = self.team_for(context)
        team_name = team.name if team else None
        results = self.services.results
        if result_id:
            result = await results.get(result_id.strip(), team=team_name)
        else:
            result = await results.latest(
                platform=PLATFORM,
                channel_id=context.channel_id,
                user_id=str(interaction.user.id),
                team=team_name,
            )
        if result is None:
            await self._reply(interaction, tr.gettext(N_("No result to export here.")))
            return
        payload: object
        if fmt == "stix":
            payload, name = stix.export_bundle(result), f"ravn-{result.id}.stix.json"
        elif fmt == "misp":
            payload, name = misp.export_event(result), f"ravn-{result.id}.misp.json"
        else:
            payload, name = embeds.public_json(result), f"ravn-{result.id}.json"
        await interaction.response.send_message(
            file=embeds.json_file(payload, name), ephemeral=True
        )

    async def handle_import(
        self,
        interaction: discord.Interaction[Any],
        attachment: discord.Attachment,
        tlp_value: str | None,
    ) -> None:
        settings = self.services.settings
        tr = get_translator(await self.locale_for(interaction))
        team = self.team_for(platform_context(interaction))
        if attachment.size > settings.import_max_bytes:
            await self._reply(interaction, tr.gettext(N_("The file is too large.")))
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        try:
            data = load_json_limited(await attachment.read(), max_bytes=settings.import_max_bytes)
            default = TLP.parse(tlp_value) if tlp_value else None
            indicators = _parse_import(data, team, default, settings.import_max_objects)
        except (JSONLimitError, ValueError) as exc:
            log.warning("import rejected", extra={"reason": str(exc)[:200]})
            await self._reply(
                interaction,
                tr.gettext(
                    N_(
                        "Ravn could not import this file. It must be a STIX 2.1 bundle or a "
                        "MISP event in JSON, with TLP markings or the tlp option."
                    )
                ),
            )
            return
        count = await self.services.store.upsert_indicators(indicators)
        log.notice("intel imported", extra={"team": team.name if team else None, "count": count})
        await self._reply(
            interaction, tr.ngettext("{n} indicator imported.", "{n} indicators imported.", count)
        )


def _parse_import(
    data: object, team: Team | None, default: TLP | None, max_objects: int
) -> list[StoredIndicator]:
    """Indicators from an uploaded STIX bundle or MISP event (FR-INT-08)."""
    feed = f"import:{team.name if team else 'none'}"
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    if data.get("type") == "bundle":
        if default is None and not stix.has_tlp_markings(data):
            raise ValueError("no TLP markings and no tlp option")
        return stix.parse_bundle(
            data, feed=feed, default_tlp=default or TLP.RED, max_objects=max_objects
        ).indicators
    if "Event" in data or "Attribute" in data:
        if default is None and not misp.has_tlp_tags(data):
            raise ValueError("no TLP tags and no tlp option")
        return misp.event_indicators(data, feed=feed, default_tlp=default or TLP.RED)
    raise ValueError("neither a STIX bundle nor a MISP event")
