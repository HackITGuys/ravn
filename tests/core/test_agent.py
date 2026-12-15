"""The agent dataset (ADR-0019): deduplicated entries with provider context, and the
streamed event shape the MCP adapter sends as progress notifications."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, ClassVar

import httpx

from ravn.config import Settings
from ravn.core.agent import (
    DEFAULT_SCORE_MEANING,
    VERDICT_MEANING,
    agent_entry_of,
    agent_event_of,
    agent_response_of,
    provider_context,
)
from ravn.core.lookups import LookupDef
from ravn.core.models import Finding, IoC, IoCType, LookupResult, Request, Verdict
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, fact
from ravn.util import utcnow

IOC = IoC(type=IoCType.SHA256, value="a" * 64, original="a" * 64)


class _HashDB(BaseProvider):
    name: ClassVar[str] = "abusech_malwarebazaar"
    display_name: ClassVar[str] = "MalwareBazaar"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.SHA256})
    about: ClassVar[str] = (
        "looks the file hash up in MalwareBazaar (abuse.ch malware sample database)"
    )
    score_meaning: ClassVar[str] = "score is the share of engines flagging the sample"

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        raise NotImplementedError


def _definition() -> LookupDef:
    return LookupDef.model_validate(
        {
            "name": "hash",
            "description": "Enrich a file hash",
            "accepts": ["sha256"],
            "providers": [{"name": "abusech_malwarebazaar"}],
        }
    )


def _finding() -> Finding:
    return Finding(
        provider="abusech_malwarebazaar",
        provider_name="MalwareBazaar",
        ioc=IOC,
        status="ok",
        verdict=Verdict.MALICIOUS,
        score=90,
        facts=[
            fact("Signature", "RedLine"),
            fact("Signature", "RedLine"),
            fact("Family", "RedLine"),
        ],
        tags=["stealer", "stealer", "malware"],
        links=["https://bazaar.abuse.ch/sample/", "https://bazaar.abuse.ch/sample/"],
        tlp=TLP.CLEAR,
        raw={"query_status": "ok", "data": [{"sha256_hash": "a" * 64}]},
        fetched_at=utcnow(),
    )


def _result() -> LookupResult:
    return LookupResult(
        id="01936f2e-6b4a-7c1d-9f0a-555555555555",
        lookup="hash",
        ioc=IOC,
        request=Request(lookup="hash", kind="lookup", query_tlp=TLP.GREEN),
        findings=[_finding()],
        verdict=Verdict.MALICIOUS,
        tlp=TLP.CLEAR,
        started_at=utcnow(),
        finished_at=utcnow(),
    )


def test_entries_are_deduplicated_and_carry_provider_context(settings: Settings) -> None:
    """ADR-0019: duplicated values are removed; `context` explains the source and its ratings."""
    provider = _HashDB(settings, httpx.AsyncClient())
    entry = agent_entry_of(_result(), _finding(), {"abusech_malwarebazaar": provider})
    assert [f.label for f in entry.facts] == ["Signature", "Family"]  # duplicate removed
    assert entry.tags == ["stealer", "malware"]
    assert entry.links == ["https://bazaar.abuse.ch/sample/"]
    assert entry.result_id == "01936f2e-6b4a-7c1d-9f0a-555555555555"
    assert entry.context.about.startswith("looks the file hash up in MalwareBazaar")
    assert entry.context.score_meaning == "score is the share of engines flagging the sample"
    assert entry.context.verdict_meaning == VERDICT_MEANING
    assert "malicious > suspicious" in entry.context.verdict_meaning


def test_an_unknown_provider_gets_a_fallback_context() -> None:
    context = provider_context({}, _finding())
    assert context.about == "MalwareBazaar (abusech_malwarebazaar)"
    assert context.score_meaning == DEFAULT_SCORE_MEANING
    assert context.verdict_meaning == VERDICT_MEANING


def test_the_streamed_event_is_the_entry_without_result_id() -> None:
    """ADR-0019: the progress notification carries the answer before the result id exists."""
    event = agent_event_of(_definition(), _finding(), {})
    dumped = event.model_dump(mode="json")
    assert "result_id" not in dumped
    assert dumped["service"] == "abusech_malwarebazaar"
    assert dumped["kind"] == "lookup" and dumped["lookup"] == "hash"
    assert dumped["verdict"] == "malicious" and dumped["score"] == 90
    assert "context" in dumped and dumped["data"]["query_status"] == "ok"


def test_the_response_envelope_mirrors_the_standard_response() -> None:
    response = agent_response_of([_result()], {})
    assert response.lookup == "hash" and response.kind == "lookup" and response.targets == 1
    (summary,) = response.results
    assert summary.verdict is Verdict.MALICIOUS and summary.ioc.value == "a" * 64
    (entry,) = response.entries
    assert entry.service == "abusech_malwarebazaar" and entry.result_id == summary.id


def test_an_empty_result_list_is_rejected() -> None:
    import pytest

    with pytest.raises(ValueError, match="at least one result"):
        agent_response_of([], {})
