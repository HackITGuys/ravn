"""The lookup response (docs/architecture.md §6): one shape for every lookup answer.

`POST /v1/lookup/{function}` and every MCP `lookup_*` tool return the same `LookupResponse`
envelope: the recognised indicators with their (cached) results and verdicts, plus the flat
`entries` list with one object per (provider, indicator) — the enriched answer Ravn produced
with its centrally held keys (ADR-0028). Since ADR-0025 there is no
`GET /v1/results/{id}/json`: results are not stored by id, only the individual lookups are
cached. Task callback pieces carry the same entries (ADR-0025/0028).
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime

from pydantic import BaseModel

from ravn.core.models import IoC, LookupResult, ProviderEntry, Verdict


class ResultSummary(BaseModel):
    """The per-indicator headline of one stored result."""

    id: str
    ioc: IoC
    verdict: Verdict
    started_at: datetime
    finished_at: datetime


class LookupResponse(BaseModel):
    """The envelope every lookup answer uses: metadata plus one summary per indicator."""

    lookup: str
    provider: str | None = None
    """Set on the dedicated per-provider calls (ADR-0030): only this provider answered.
    Null on the combined fan-out, where every provider accepting the type answers."""

    targets: int
    """How many indicators were looked up: 1, except for an expanded CIDR block or range."""

    results: list[ResultSummary]
    entries: list[ProviderEntry] = []
    """One entry per (provider, indicator): `provider`, `ioc`, `status`, `verdict`, `data`
    (the provider's raw JSON), `error`, `fetched_at`. Never an API key (ADR-0028)."""

    callback_secret: str | None = None
    """The shared secret of this call's callback registration, returned once (ADR-0022).

    Present only when the call registered a `callback_url`."""


def response_of(
    results: Sequence[LookupResult], *, callback_secret: str | None = None
) -> LookupResponse:
    """The response for one lookup call."""
    if not results:
        raise ValueError("a lookup response needs at least one result")
    first = results[0]
    return LookupResponse(
        lookup=first.lookup,
        provider=first.request.provider,
        targets=len(results),
        results=[
            ResultSummary(
                id=result.id,
                ioc=result.ioc,
                verdict=result.verdict,
                started_at=result.started_at,
                finished_at=result.finished_at,
            )
            for result in results
        ],
        entries=[entry for result in results for entry in result.entries],
        callback_secret=callback_secret,
    )
