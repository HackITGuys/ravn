"""The standard IOC response (ADR-0013, FR-OUT-07): one shape for every lookup answer.

Every surface that answers a question about an indicator — `POST /v1/lookup/{function}`,
every MCP `lookup_*` tool, and `GET /v1/results/{id}/json` when a stored result is
retrieved — returns the same `LookupResponse` envelope. Its `entries` is a flat list of
objects, **one object per (service, indicator)**: an indicator looked up by five sources
appears five times, and two hashes looked up by the same five sources appear ten times.

Every entry carries the same base content, so entries from different calls can be
concatenated into one list without losing meaning:

- what was looked up: `lookup`, `kind`, `ioc`, and the `service` / `service_name` it
  comes from, plus `result_id` to trace the stored `LookupResult`
- the result that service got: `status`, `verdict`, `score`, `facts`, `tags`, `links`,
  `tlp`, the `data` payload, `cached` and `fetched_at`
- when the lookup failed, the standard error definition in `error`:
  `{"code": <HTTP status or null>, "type": <ErrorType>, "message": <text>}`

`data` is the source's payload **trimmed of bloat at this output boundary** (ADR-0017,
`trim_data`): providers store the entire original response in the finding, the stored
result and both caches; only the answer a caller sees is slimmed down.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Any

from pydantic import BaseModel

from ravn.core.lookups import LookupKind
from ravn.core.models import (
    ErrorInfo,
    Fact,
    Finding,
    FindingStatus,
    IoC,
    LookupResult,
    Verdict,
)
from ravn.intel.tlp import TLP

MAX_DATA_DEPTH = 12
"""Nesting levels kept in an entry's `data`; deeper levels collapse to a marker."""

MAX_DATA_ITEMS = 100
"""List items and object keys kept in an entry's `data`."""

MAX_DATA_STRING = 4096
"""Characters kept per string in an entry's `data`."""

_TRUNCATED = "…"


def trim_data(value: Any, depth: int = 0) -> Any:
    """Remove bloat from a stored source payload for the output (ADR-0017).

    Applied only when an entry is built for a caller: the finding, the stored result and
    both caches keep the entire original response. Lists and objects are capped at
    `MAX_DATA_ITEMS`, strings at `MAX_DATA_STRING` characters, nesting at `MAX_DATA_DEPTH`;
    everything beyond is cut, with a `…` marker where a value itself was cut.
    """
    if depth >= MAX_DATA_DEPTH:
        return _TRUNCATED
    if isinstance(value, str):
        return value if len(value) <= MAX_DATA_STRING else value[:MAX_DATA_STRING] + _TRUNCATED
    if isinstance(value, list):
        return [trim_data(item, depth + 1) for item in value[:MAX_DATA_ITEMS]]
    if isinstance(value, dict):
        items = list(value.items())[:MAX_DATA_ITEMS]
        return {str(key): trim_data(item, depth + 1) for key, item in items}
    return value


class LookupEntry(BaseModel):
    """One (service, indicator) object of an IOC response. The same fields on every object."""

    service: str
    """Registry name of the source the answer comes from, e.g. ``abuseipdb``."""

    service_name: str
    """Display name of the source, e.g. ``AbuseIPDB``."""

    lookup: str
    """The function that ran, e.g. ``hash``."""

    kind: LookupKind
    ioc: IoC
    """The item that was looked up: ``type``, normalised ``value`` and ``original``."""

    result_id: str
    """The stored `LookupResult` this entry belongs to; the handle for export."""

    status: FindingStatus
    verdict: Verdict
    """This service's verdict about the indicator."""

    score: int | None = None
    facts: list[Fact] = []
    tags: list[str] = []
    links: list[str] = []
    tlp: TLP
    data: dict[str, Any] = {}
    """The payload the source returned, untrusted, trimmed of bloat at this boundary
    (ADR-0017); the stored result keeps the entire original response."""

    error: ErrorInfo | None = None
    """The standard error definition when this lookup failed; null when it did not."""

    cached: bool = False
    fetched_at: datetime


class ResultSummary(BaseModel):
    """The per-indicator headline of one stored result: its aggregate verdict and TLP."""

    id: str
    ioc: IoC
    query_tlp: TLP
    """OPSEC label the question was asked under."""

    verdict: Verdict
    tlp: TLP
    started_at: datetime
    finished_at: datetime


class LookupResponse(BaseModel):
    """The envelope every IOC response uses: metadata plus the flat `entries` list."""

    lookup: str
    kind: LookupKind
    targets: int
    """How many indicators were looked up: 1, except for an expanded CIDR block or range."""

    results: list[ResultSummary]
    entries: list[LookupEntry]
    """One object per (service, indicator), in lookup order; the standard list of objects."""


def entry_of(result: LookupResult, finding: Finding) -> LookupEntry:
    """One finding as a standard entry object."""

    return LookupEntry(
        service=finding.provider,
        service_name=finding.provider_name,
        lookup=result.lookup,
        kind=result.request.kind,
        ioc=finding.ioc,
        result_id=result.id,
        status=finding.status,
        verdict=finding.verdict,
        score=finding.score,
        facts=finding.facts,
        tags=finding.tags,
        links=finding.links,
        tlp=finding.tlp,
        data=trim_data(finding.raw),
        error=finding.error,
        cached=finding.cached,
        fetched_at=finding.fetched_at,
    )


def response_of(results: Sequence[LookupResult]) -> LookupResponse:
    """The standard response for one lookup call: every result's entries in one flat list."""

    if not results:
        raise ValueError("a lookup response needs at least one result")
    first = results[0]
    return LookupResponse(
        lookup=first.lookup,
        kind=first.request.kind,
        targets=len(results),
        results=[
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
        ],
        entries=[entry_of(result, finding) for result in results for finding in result.findings],
    )
