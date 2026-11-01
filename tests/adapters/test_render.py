"""Output safety (FR-IOC-04, FR-OUT-01/02/04, NFR-SEC-03) and rendering."""

from __future__ import annotations

from ravn.adapters import render
from ravn.adapters.discord import render as embeds
from ravn.adapters.text import render_text
from ravn.core.models import (
    Fact,
    Finding,
    IoC,
    IoCType,
    PlatformContext,
    Request,
    TaskResult,
    Verdict,
)
from ravn.i18n import Translator
from ravn.intel.tlp import TLP

TR = Translator("en")


def _finding(
    name: str,
    facts: list[Fact],
    *,
    status: str = "ok",
    tags: list[str] | None = None,
    verdict: Verdict = Verdict.MALICIOUS,
    error: str | None = None,
) -> Finding:
    return Finding.model_validate(
        {
            "provider": name.lower(),
            "provider_name": name,
            "status": status,
            "verdict": verdict,
            "ioc": {"type": "ipv4", "value": "8.8.8.8", "original": "8.8.8.8"},
            "facts": facts,
            "tags": tags or [],
            "links": ["https://provider.example/x"],
            "tlp": "green",
            "error": error,
            "fetched_at": "2026-10-31T12:00:00Z",
        }
    )


def _result(
    findings: list[Finding],
    ioc_type: IoCType = IoCType.IPV4,
    withheld: dict[TLP, int] | None = None,
) -> TaskResult:
    value = {"ipv4": "8.8.8.8", "cve": "CVE-2021-44228", "attack": "T1059"}[ioc_type.value]
    return TaskResult.model_validate(
        {
            "id": "0190f5a0-0000-7000-8000-000000000001",
            "task": "ip",
            "ioc": IoC(type=ioc_type, value=value, original=value),
            "request": Request(
                platform="cli", context=PlatformContext(), user_id="u", team="t", task="ip"
            ),
            "findings": findings,
            "withheld": withheld or {},
            "verdict": "malicious",
            "tlp": "green",
            "started_at": "2026-10-31T12:00:00Z",
            "finished_at": "2026-10-31T12:00:01Z",
        }
    )


def test_safe_text_strips_controls_and_defangs() -> None:
    hostile = "ok‮evil\x1b[31m red\nnext https://evil.example/x"
    text = render.safe_text(hostile, 200)
    assert "‮" not in text and "\x1b" not in text and "\n" not in text
    assert "hxxps[://]evil[.]example/x" in text
    assert render.safe_text("x" * 50, 10) == "x" * 9 + "…"


def test_discord_escapes_mentions_and_markdown() -> None:
    hostile = _finding(
        "Evil **Org**",
        [Fact(label="Org", value="@everyone <@&123456789012345678> [x](https://a.example)")],
    )
    embed, truncated = embeds.result_embed(_result([hostile]), TR)
    field = embed.fields[0]
    assert "@everyone" not in field.value or "@​everyone" in field.value
    assert "<@&123456789012345678>" not in field.value
    assert "\\*\\*Org\\*\\*" in field.name
    assert "https://a.example" not in field.value  # defanged inside untrusted text
    assert not truncated


def test_titles_and_cve_wording() -> None:
    ip = _result([_finding("A", [])])
    assert render.title(ip, TR) == "🟥 Malicious · 8.8.8[.]8"
    cve = _result([_finding("A", [])], IoCType.CVE)
    assert render.title(cve, TR) == "🟥 Exploited in the wild · CVE-2021-44228"
    attack = _result([_finding("A", [])], IoCType.ATTACK)
    assert render.title(attack, TR) == "T1059"


def test_unavailable_and_withheld_sources_are_listed() -> None:
    result = _result(
        [
            _finding("A", [Fact(label="Score", value="1")]),
            _finding("B", [], status="not_found"),
            _finding("C", [], status="timeout", error="no answer in time"),
        ],
        withheld={TLP.AMBER: 2},
    )
    embed, _ = embeds.result_embed(result, TR)
    names = [f.name for f in embed.fields]
    assert names[1:] == ["No data", "Not available", "Withheld"]
    assert embed.fields[2].value == "C: no answer in time"
    assert embed.fields[3].value == "2 results withheld (TLP:AMBER)"
    assert embed.footer.text is not None and embed.footer.text.startswith("TLP:GREEN")


def test_embed_limits_trigger_json_attachment() -> None:
    many = [_finding(f"P{i}", [Fact(label="Detail", value="x" * 900)]) for i in range(30)]
    embed, truncated = embeds.result_embed(_result(many), TR)
    assert truncated and len(embed) <= 6000 and len(embed.fields) <= 25


def test_translated_flag_values() -> None:
    finding = _finding("Tor", [Fact(label="Tor exit node", value="no", translate_value=True)])
    text = render_text(_result([finding]))
    assert "Tor exit node: no" in text and "8.8.8[.]8" in text
