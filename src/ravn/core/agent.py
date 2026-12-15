"""The agent dataset: the filtered IOC response an MCP tool streams and returns (ADR-0019).

An LLM agent does not need the raw wire shape; it needs a small, honest dataset it can reason
over, plus the context to read it: what each source actually looked up, and what its ratings
mean. This module builds that from a `LookupResult`:

- **duplicated values are removed**: `facts`, `tags` and `links` of every entry are deduplicated
  (order preserved), on top of the dedup the engine already does on targets and cached
  findings. `data` is trimmed of bloat exactly like the standard response (ADR-0017).
- **each entry carries `context`**: the provider's `about` line (what it looked up, e.g. "looks
  the file hash up in MalwareBazaar, the abuse.ch malware sample database"), the shared
  `verdict_meaning` (severity order of the verdicts) and the provider's own `score_meaning`
  (what its 0-100 score means, e.g. AbuseIPDB's abuse confidence percentage).

The envelope mirrors the standard IOC response (ADR-0013): same `lookup`, `kind`, `targets`
and `results`, and `entries` is still one object per (service, indicator) — the entries just
carry the extra `context` and deduplicated lists. The REST API keeps returning the standard
response; only the MCP adapter answers with this dataset.

While a call runs, the MCP adapter streams each entry as a progress notification
(`AgentEvent`: the same object without `result_id`, which only exists once the result is
stored). The tool's final result is the complete `AgentResponse`.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from pydantic import BaseModel

from ravn.core.lookups import LookupDef, LookupKind
from ravn.core.models import (
    ErrorInfo,
    Fact,
    Finding,
    FindingStatus,
    IoC,
    LookupResult,
    Verdict,
)
from ravn.core.output import ResultSummary, trim_data
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider

VERDICT_MEANING = (
    "verdict rates the indicator; severity order: malicious > suspicious > harmless > unknown. "
    "The result's aggregate verdict is the worst source verdict for a `worst` function, "
    "else the weighted mean of the source verdicts mapped onto the same scale."
)
"""What the verdicts mean; shared by every entry of the dataset."""

DEFAULT_SCORE_MEANING = (
    "score is the source's own 0-100 rating of the indicator, higher meaning worse; "
    "null when the source gave no score."
)
"""Fallback when a provider does not document its score (BaseProvider.score_meaning)."""


class ProviderContext(BaseModel):
    """How to read one source's answer: what it looked up and what its ratings mean."""

    about: str
    """What this provider's lookup does, in one line (BaseProvider.about)."""

    verdict_meaning: str
    """The severity order of `verdict` and how the aggregate verdict is computed."""

    score_meaning: str
    """What this source's `score` means."""


def provider_context(providers: Mapping[str, BaseProvider], finding: Finding) -> ProviderContext:
    """The context block of one finding, from the provider registry when it is known."""
    provider = providers.get(finding.provider)
    if provider is None:
        return ProviderContext(
            about=f"{finding.provider_name} ({finding.provider})",
            verdict_meaning=VERDICT_MEANING,
            score_meaning=DEFAULT_SCORE_MEANING,
        )
    return ProviderContext(
        about=provider.about or f"{provider.display_name} lookup",
        verdict_meaning=VERDICT_MEANING,
        score_meaning=provider.score_meaning or DEFAULT_SCORE_MEANING,
    )


def _dedupe_facts(facts: Sequence[Fact]) -> list[Fact]:
    seen: set[tuple[str, str]] = set()
    out: list[Fact] = []
    for item in facts:
        if (item.label, item.value) in seen:
            continue
        seen.add((item.label, item.value))
        out.append(item)
    return out


def _dedupe(values: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        out.append(value)
    return out


def _entry_fields(lookup: str, kind: LookupKind, finding: Finding) -> dict[str, Any]:
    """The shared fields of an agent entry: the standard entry content (ADR-0013) with
    duplicated values removed and `data` trimmed at this boundary (ADR-0017)."""
    return {
        "service": finding.provider,
        "service_name": finding.provider_name,
        "lookup": lookup,
        "kind": kind,
        "ioc": finding.ioc,
        "status": finding.status,
        "verdict": finding.verdict,
        "score": finding.score,
        "facts": _dedupe_facts(finding.facts),
        "tags": _dedupe(finding.tags),
        "links": _dedupe(finding.links),
        "tlp": finding.tlp,
        "data": trim_data(finding.raw),
        "error": finding.error,
        "cached": finding.cached,
        "fetched_at": finding.fetched_at,
    }


class AgentEvent(BaseModel):
    """One source's answer, streamed as an MCP progress notification while the call runs.

    The same object as an entry of the final response, minus `result_id`: the id is minted
    when the result is stored, after the last source answered.
    """

    service: str
    service_name: str
    lookup: str
    kind: LookupKind
    ioc: IoC
    status: FindingStatus
    verdict: Verdict
    score: int | None = None
    facts: list[Fact] = []
    tags: list[str] = []
    links: list[str] = []
    tlp: TLP
    data: dict[str, Any] = {}
    error: ErrorInfo | None = None
    cached: bool = False
    fetched_at: datetime
    context: ProviderContext


class AgentEntry(AgentEvent):
    """One (service, indicator) object of the agent dataset: an `AgentEvent` plus the id of
    the stored `LookupResult` it belongs to."""

    result_id: str


class AgentResponse(BaseModel):
    """The envelope an MCP `lookup_*` tool returns: the standard response's shape, with
    entries that are `AgentEntry` objects (deduplicated, with `context`)."""

    lookup: str
    kind: LookupKind
    targets: int
    results: list[ResultSummary]
    entries: list[AgentEntry]


def agent_event_of(
    definition: LookupDef, finding: Finding, providers: Mapping[str, BaseProvider]
) -> AgentEvent:
    """One finding as a streamable event, with its provider context and deduplicated lists."""
    return AgentEvent(
        **_entry_fields(definition.name, definition.kind, finding),
        context=provider_context(providers, finding),
    )


def agent_entry_of(
    result: LookupResult, finding: Finding, providers: Mapping[str, BaseProvider]
) -> AgentEntry:
    """One finding of a stored result as a dataset entry, with its `result_id`."""
    return AgentEntry(
        **_entry_fields(result.lookup, result.request.kind, finding),
        result_id=result.id,
        context=provider_context(providers, finding),
    )


def agent_response_of(
    results: Sequence[LookupResult], providers: Mapping[str, BaseProvider]
) -> AgentResponse:
    """The agent dataset for one lookup call: every result's entries in one flat list."""
    if not results:
        raise ValueError("an agent response needs at least one result")
    first = results[0]
    summaries = [
        ResultSummary(
            id=result.id,
            ioc=result.ioc,
            query_tlp=result.request.query_tlp,
            verdict=result.verdict,
            tlp=result.tlp,
            started_at=result.started_at,
            finished_at=result.finished_at,
        )
        for result in results
    ]
    return AgentResponse(
        lookup=first.lookup,
        kind=first.request.kind,
        targets=len(results),
        results=summaries,
        entries=[
            agent_entry_of(result, finding, providers)
            for result in results
            for finding in result.findings
        ],
    )
