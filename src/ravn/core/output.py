"""The lookup response (docs/architecture.md §6): one shape for every lookup answer.

`POST /v1/lookup/{function}` and every MCP `lookup_*` tool return the same `LookupResponse`
envelope. Since ADR-0022 there are no in-process sources, so the envelope carries the
recognised indicators and their (cached) results; the enrichment itself is delivered to the
call's callback by a bot. Since ADR-0025 there is no `GET /v1/results/{id}/json`: results are
not stored by id, only the individual lookups are cached.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime

from pydantic import BaseModel

from ravn.core.models import IoC, LookupResult, Verdict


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
    targets: int
    """How many indicators were looked up: 1, except for an expanded CIDR block or range."""

    results: list[ResultSummary]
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
        callback_secret=callback_secret,
    )
