"""The lookup engine (docs/architecture.md §6). Every interface runs lookups through here.

Since ADR-0028 Ravn is the centralised lookup gateway again: a lookup recognises the indicator,
queries every configured provider that accepts its type (the service keys stay in Ravn's
env/`/run/secrets`, ADR-0028), aggregates the worst verdict and caches the enriched answer.
Bots and MCP clients only authenticate to Ravn; they never see a key. There is no access
control beyond the bearer token (ADR-0006).

Since ADR-0025 every answer is cached per indicator (`LookupCache`), and lookups of one
function run **serialized** — a per-function lock — so the same type never runs twice
concurrently and the cache is always the first place a repeat question is answered from.
Lookups of different functions run in parallel.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Sequence
from typing import Any

from ravn.config import Settings
from ravn.core.ioc import parse_ioc, parse_ip_targets
from ravn.core.lookups import LookupDef, LookupSet
from ravn.core.models import IP_LIKE_TYPES, IoC, LookupResult, ProviderEntry, Request
from ravn.core.providers import ProviderClient, ProviderDef, ProviderSet, aggregate_verdict
from ravn.core.stores import LookupCache
from ravn.logging import get_logger
from ravn.metrics import LOOKUP_CACHE, LOOKUP_DURATION, LOOKUP_RUNS, PROVIDER_RUNS, REFUSALS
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
    def __init__(
        self,
        settings: Settings,
        functions: LookupSet,
        cache: LookupCache,
        providers: ProviderSet,
        client: ProviderClient,
    ) -> None:
        self.settings = settings
        self.functions = functions
        self.cache = cache
        self.providers = providers
        self.client = client
        self._locks: dict[str, asyncio.Lock] = {}
        """One lock per lookup function: same-type lookups are serialized (ADR-0025)."""

    def definition(self, request: Request) -> LookupDef:
        """The function the request names, or a refusal (raises)."""
        definition = self.functions.get(request.lookup)
        if definition is None:
            raise self._refuse("Unknown lookup function.", "unknown")
        return definition

    def targets(self, definition: LookupDef, raw_value: str, *, explode: bool = False) -> list[IoC]:
        """One indicator, a whole CIDR block, or every address of an exploded block/range.

        A CIDR block is one whole-range target unless `explode=True` (ADR-0030); only an
        expansion past the configured cap raises `IoCError`.
        """
        if set(definition.accepts) & IP_LIKE_TYPES:
            return parse_ip_targets(raw_value, self.settings.cidr_max_addresses, explode=explode)
        return [parse_ioc(raw_value, definition.accepts)]

    async def run(self, request: Request, raw_value: str) -> LookupResult:
        definition = self.definition(request)
        ioc = parse_ioc(raw_value, definition.accepts)
        return await self.execute(definition, ioc, request)

    async def run_provider(
        self, request: Request, provider_name: str, raw_value: str, *, explode: bool = False
    ) -> list[LookupResult]:
        """The dedicated per-provider call (ADR-0030): only this provider answers the question.

        The answer is cached under the provider's own scope, never mixed with the combined
        fan-out. Raises `LookupRefusedError` for an unknown provider, or when the provider
        does not accept the indicator's type.
        """
        definition = self.definition(request)
        provider = self.providers.get(provider_name)
        if provider is None:
            raise self._refuse(
                "Unknown provider: {provider}.", "unknown-provider", provider=provider_name
            )
        targets = self.targets(definition, raw_value, explode=explode)
        for ioc in targets:
            if ioc.type not in provider.accepts:
                raise self._refuse(
                    "Provider {provider} does not answer {kind} values.",
                    "provider-type-mismatch",
                    provider=provider.name,
                    kind=ioc.type.value,
                )
        scoped = request.model_copy(update={"provider": provider.name})
        return await self.run_targets(scoped, targets, providers=[provider])

    async def run_targets(
        self,
        request: Request,
        targets: Sequence[IoC],
        *,
        providers: Sequence[ProviderDef] | None = None,
    ) -> list[LookupResult]:
        """One result per distinct target, e.g. every address in a CIDR block (FR-IOC-06)."""
        definition = self.definition(request)
        results: list[LookupResult] = []
        seen: set[tuple[str, str]] = set()
        for ioc in targets:
            if (ioc.type.value, ioc.value) in seen:
                continue
            seen.add((ioc.type.value, ioc.value))
            results.append(await self.execute(definition, ioc, request, providers=providers))
        return results

    async def execute(
        self,
        definition: LookupDef,
        ioc: IoC,
        request: Request,
        *,
        providers: Sequence[ProviderDef] | None = None,
    ) -> LookupResult:
        """Answer one indicator: from the cache when present, else run the lookup and cache it.

        The per-function lock serializes same-type lookups, so two concurrent calls for the
        same function cannot both miss the cache and run the lookup twice (ADR-0025).
        """
        lock = self._locks.setdefault(definition.name, asyncio.Lock())
        async with lock:
            cached = await self.cache.get(definition.name, ioc, request.provider)
            if cached is not None:
                LOOKUP_CACHE.labels(outcome="hit").inc()
                log.info(
                    "lookup served from cache",
                    extra={
                        "lookup": definition.name,
                        "ioc_type": ioc.type.value,
                        "result_id": cached.id,
                    },
                )
                log.info("lookup indicator", extra={"result_id": cached.id, "ioc": ioc.value})
                return cached
            LOOKUP_CACHE.labels(outcome="miss").inc()
            started, clock = utcnow(), time.monotonic()
            entries = await self._query_providers(ioc, providers)
            result = LookupResult(
                id=str(uuid.uuid7()),
                lookup=definition.name,
                ioc=ioc,
                request=request,
                verdict=aggregate_verdict(entries),
                entries=entries,
                started_at=started,
                finished_at=utcnow(),
            )
            await self.cache.put(result)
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

    async def _query_providers(
        self, ioc: IoC, providers: Sequence[ProviderDef] | None = None
    ) -> list[ProviderEntry]:
        """Ask every provider that accepts this indicator type, concurrently. One failing
        provider never fails the lookup: it becomes an entry with a status and an error
        (ADR-0028)."""

        async def query_one(definition: Any) -> ProviderEntry:
            key = self.client.key_for(definition)
            entry = await self.client.query(definition, key, ioc)
            PROVIDER_RUNS.labels(provider=definition.name, status=entry.status).inc()
            if entry.status != "ok":
                log.info(
                    "provider did not answer cleanly",
                    extra={
                        "provider": definition.name,
                        "status": entry.status,
                        "ioc_type": ioc.type.value,
                    },
                )
            return entry

        definitions = (
            list(providers) if providers is not None else self.providers.for_type(ioc.type)
        )
        entries = list(await asyncio.gather(*(query_one(d) for d in definitions)))
        entries.sort(key=lambda e: e.provider)
        return entries

    @staticmethod
    def _refuse(message: str, reason: str, **params: str) -> LookupRefusedError:
        REFUSALS.labels(reason=reason).inc()
        return LookupRefusedError(message, reason, **params)
