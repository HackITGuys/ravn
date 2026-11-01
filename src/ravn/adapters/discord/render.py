"""Discord embeds for task results. All untrusted text is escaped and length-limited.

Ravn never puts URLs in message content, so Discord does not unfurl anything; links only
appear inside embeds and only point to the providers' own pages (FR-OUT-03).
"""

from __future__ import annotations

import json
from io import BytesIO

import discord

from ravn.adapters import render
from ravn.core.engine import ExtractResult
from ravn.core.models import Finding, TaskResult, Verdict
from ravn.i18n import N_, Translator

TITLE_MAX = 256
FIELD_NAME_MAX = 256
FIELD_VALUE_MAX = 1024
DESCRIPTION_MAX = 4096
FOOTER_MAX = 2048
EMBED_TOTAL_MAX = 6000
EMBED_FIELDS_MAX = 25
FACT_VALUE_MAX = 300

COLOURS = {
    Verdict.MALICIOUS: discord.Colour(0xD7263D),
    Verdict.SUSPICIOUS: discord.Colour(0xF49D37),
    Verdict.HARMLESS: discord.Colour(0x2E933C),
    Verdict.UNKNOWN: discord.Colour(0x8D99AE),
}


def escape(text: str) -> str:
    """Neutralise markdown and mentions in untrusted text (FR-OUT-04)."""
    return discord.utils.escape_mentions(discord.utils.escape_markdown(text, ignore_links=False))


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _finding_value(finding: Finding, tr: Translator) -> str:
    lines = [
        f"**{escape(tr.gettext(f.label))}** {escape(render.fact_value(f, tr, FACT_VALUE_MAX))}"
        for f in finding.facts
    ]
    if finding.tags:
        tags = ", ".join(render.safe_text(t, 40) for t in finding.tags[:8])
        lines.append(f"**{escape(tr.gettext(N_('Tags')))}** {escape(tags)}")
    if finding.links:
        lines.append(f"[{tr.gettext(N_('Open'))}]({finding.links[0]})")
    if finding.cached:
        lines.append(f"-# {tr.gettext(N_('cached'))}")
    value = "\n".join(lines) or "—"
    return _clip(value, FIELD_VALUE_MAX)


class _Budget:
    """Tracks Discord's per-embed limits (25 fields, about 6 000 characters)."""

    def __init__(self, used: int) -> None:
        self.used = used
        self.fields = 0
        self.truncated = False

    def take(self, name: str, value: str) -> bool:
        cost = len(name) + len(value)
        if self.fields >= EMBED_FIELDS_MAX - 1 or self.used + cost > EMBED_TOTAL_MAX - 200:
            self.truncated = True
            return False
        self.used += cost
        self.fields += 1
        return True


def result_embed(
    result: TaskResult,
    tr: Translator,
    *,
    findings: list[Finding] | None = None,
    heading: str | None = None,
) -> tuple[discord.Embed, bool]:
    """The embed for a result, and whether it had to be truncated (then attach JSON)."""
    shown = result.findings if findings is None else findings
    title = _clip(heading or render.title(result, tr), TITLE_MAX)
    embed = discord.Embed(title=title, colour=COLOURS[result.verdict])
    footer = _clip(f"{result.tlp.label} · ravn · {result.id}", FOOTER_MAX)
    budget = _Budget(len(title) + len(footer))

    for finding in (f for f in shown if f.status == "ok"):
        name = _clip(
            escape(finding.provider_name) + _verdict_suffix(result, finding, tr), FIELD_NAME_MAX
        )
        value = _finding_value(finding, tr)
        if budget.take(name, value):
            embed.add_field(name=name, value=value, inline=False)

    no_data = [escape(f.provider_name) for f in shown if f.status == "not_found"]
    unavailable = [
        escape(render.status_line(f, tr)) for f in shown if f.status not in ("ok", "not_found")
    ]
    withheld = render.withheld_line(result, tr) if findings is None else None
    for label, items in ((N_("No data"), no_data), (N_("Not available"), unavailable)):
        if items:
            name, value = tr.gettext(label), _clip(" · ".join(items), FIELD_VALUE_MAX)
            if budget.take(name, value):
                embed.add_field(name=name, value=value, inline=False)
    if withheld and budget.take(tr.gettext(N_("Withheld")), withheld):
        embed.add_field(name=tr.gettext(N_("Withheld")), value=withheld, inline=False)
    if budget.truncated:
        embed.description = tr.gettext(N_("Too many results to show; see the attached JSON."))
    embed.set_footer(text=footer)
    return embed, budget.truncated


def _verdict_suffix(result: TaskResult, finding: Finding, tr: Translator) -> str:
    if result.ioc.type in render.NO_VERDICT_TYPES or finding.verdict is Verdict.UNKNOWN:
        return ""
    emoji = render.VERDICT_EMOJI[finding.verdict]
    return f" · {emoji} {render.verdict_label(result, finding.verdict, tr)}"


def private_embed(result: TaskResult, tr: Translator) -> discord.Embed:
    heading = tr.gettext(N_("Only for you: results above this channel's TLP limit"))
    embed, _ = result_embed(result, tr, findings=result.private_findings, heading=heading)
    embed.colour = discord.Colour.dark_grey()
    return embed


def extract_embed(extract: ExtractResult, tr: Translator) -> discord.Embed:
    count = len(extract.results)
    embed = discord.Embed(
        title=tr.ngettext("{n} indicator enriched", "{n} indicators enriched", count),
        colour=COLOURS[
            max(
                (r.verdict for r in extract.results),
                key=lambda v: v.severity,
                default=Verdict.UNKNOWN,
            )
        ],
    )
    lines = []
    for result in extract.results:
        ok = sum(1 for f in result.findings if f.status == "ok")
        lines.append(
            f"{escape(render.title(result, tr))} — " + tr.ngettext("{n} source", "{n} sources", ok)
        )
    embed.description = _clip(
        "\n".join(lines) or tr.gettext(N_("No indicators found.")), DESCRIPTION_MAX
    )
    notes = []
    if extract.skipped:
        notes.append(
            tr.ngettext(
                "{n} more indicator skipped (limit)",
                "{n} more indicators skipped (limit)",
                extract.skipped,
            )
        )
    if extract.unsupported:
        notes.append(
            tr.ngettext(
                "{n} indicator has no matching command here",
                "{n} indicators have no matching command here",
                len(extract.unsupported),
            )
        )
    if notes:
        embed.set_footer(text=_clip(" · ".join(notes), FOOTER_MAX))
    return embed


def json_file(payload: object, filename: str) -> discord.File:
    data = json.dumps(payload, indent=2, ensure_ascii=False, default=str).encode()
    return discord.File(BytesIO(data), filename=filename)


def public_json(result: TaskResult) -> dict[str, object]:
    """The result as JSON without the requester-only findings."""
    return result.model_dump(mode="json", exclude={"private_findings"})
