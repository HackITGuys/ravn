"""The lookup engine (docs/architecture.md §6). Every interface runs lookups through here.

Since ADR-0022 Ravn has no in-process sources: a lookup recognises the indicator(s), stores
the result, and the enrichment is delivered to the call's callback by a bot. There is no
access control beyond the bearer token (ADR-0006): everyone who can call the API may run every
function and read every result.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Sequence

from ravn.config import Settings
from ravn.core.ioc import parse_ioc, parse_ip_targets
from ravn.core.lookups import LookupDef, LookupSet
from ravn.core.models import IP_TYPES, IoC, LookupResult, Request, Verdict
from ravn.core.stores import ResultStore
from ravn.logging import get_logger
from ravn.metrics import LOOKUP_DURATION, LOOKUP_RUNS, REFUSALS
from ravn.util import utcnow

log = get_logger(__name__)


class LookupRefusedError(Exception):
    """The request cannot run (unknown function). `message` is for the caller."""

    def __init__(self, message: str, reason: str, **params: str) -> None:
        super().__init__(message)
        self.message = message
        self.reason = reason
        self.params = params


class Engine:
    def __init__(self, settings: Settings, functions: LookupSet, results: ResultStore) -> None:
        self.settings = settings
        self.functions = functions
        self.results = results

    def definition(self, request: Request) -> LookupDef:
        """The function the request names, or a refusal (raises)."""
        definition = self.functions.get(request.lookup)
        if definition is None:
            raise self._refuse("Unknown lookup function.", "unknown")
        return definition

    def targets(self, definition: LookupDef, raw_value: str) -> list[IoC]:
        """One indicator, or every address of a CIDR block or range (FR-IOC-06).

        Raises `IoCError` when the value is unusable or expands past the configured cap.
        """
        if set(definition.accepts) & IP_TYPES:
            return parse_ip_targets(raw_value, self.settings.cidr_max_addresses)
        return [parse_ioc(raw_value, definition.accepts)]

    async def run(self, request: Request, raw_value: str) -> LookupResult:
        definition = self.definition(request)
        ioc = parse_ioc(raw_value, definition.accepts)
        return await self.execute(definition, ioc, request)

    async def run_targets(self, request: Request, targets: Sequence[IoC]) -> list[LookupResult]:
        """One result per distinct target, e.g. every address in a CIDR block (FR-IOC-06)."""
        definition = self.definition(request)
        results: list[LookupResult] = []
        seen: set[tuple[str, str]] = set()
        for ioc in targets:
            if (ioc.type.value, ioc.value) in seen:
                continue
            seen.add((ioc.type.value, ioc.value))
            results.append(await self.execute(definition, ioc, request))
        return results

    async def execute(self, definition: LookupDef, ioc: IoC, request: Request) -> LookupResult:
        started, clock = utcnow(), time.monotonic()
        result = LookupResult(
            id=str(uuid.uuid7()),
            lookup=definition.name,
            ioc=ioc,
            request=request,
            verdict=Verdict.UNKNOWN,
            started_at=started,
            finished_at=utcnow(),
        )
        await self.results.save(result)
        LOOKUP_RUNS.labels(lookup=definition.name, verdict=result.verdict.value).inc()
        LOOKUP_DURATION.labels(lookup=definition.name).observe(time.monotonic() - clock)
        log.notice(
            "lookup executed",
            extra={
                "lookup": definition.name,
                "ioc_type": ioc.type.value,
                "verdict": result.verdict.value,
                "result_id": result.id,
            },
        )
        log.info("lookup indicator", extra={"result_id": result.id, "ioc": ioc.value})
        return result

    @staticmethod
    def _refuse(message: str, reason: str, **params: str) -> LookupRefusedError:
        REFUSALS.labels(reason=reason).inc()
        return LookupRefusedError(message, reason, **params)
