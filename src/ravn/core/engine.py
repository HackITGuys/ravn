"""The lookup engine (docs/architecture.md §6). Every interface runs lookups through here.

There is no access control (ADR-0006): everyone who can reach Ravn may run every lookup and
sees every finding, whatever its TLP. The query TLP still keeps sensitive questions away
from services that publish what they are asked, and away from scan sources.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime

from ravn.config import Settings
from ravn.core.cache import Cache, ReplyCache
from ravn.core.hashes import related_hashes
from ravn.core.ioc import parse_ioc, parse_ip_targets
from ravn.core.lookups import LookupDef, LookupSet, ProviderRef, VerdictConfig
from ravn.core.models import (
    HASH_TYPES,
    IP_TYPES,
    ErrorInfo,
    ErrorType,
    Finding,
    IoC,
    IoCType,
    LookupResult,
    Request,
    Verdict,
)
from ravn.core.stores import ResultStore
from ravn.intel.tlp import TLP
from ravn.logging import get_logger
from ravn.metrics import LOOKUP_DURATION, LOOKUP_RUNS, REFUSALS
from ravn.providers.base import BaseProvider
from ravn.util import utcnow

log = get_logger(__name__)

SUBMIT_BLOCKED_FROM = TLP.AMBER
"""Queries at this TLP or higher never reach submit sources or `discloses_query` sources."""

OnFinding = Callable[[Finding], Awaitable[None]]
"""Streaming hook (ADR-0019): called with each finding as its provider answers, in
completion order, before the `LookupResult` is assembled. Callers that do not stream
pass nothing and the engine behaves exactly as before."""


class LookupRefusedError(Exception):
    """The request cannot run (unknown function, OPSEC). `message` is for the caller."""

    def __init__(self, message: str, reason: str, **params: str) -> None:
        super().__init__(message)
        self.message = message
        self.reason = reason
        self.params = params


@dataclass(frozen=True)
class Prepared:
    definition: LookupDef
    refs: list[ProviderRef]
    """The lookup pass: the function's own sources, or its lookup's when this is a scan."""
    ioc: IoC
    request: Request


def result_tlp(findings: Iterable[Finding]) -> TLP:
    """The label of the whole result: the most restrictive TLP among findings with data.

    An empty "no data" row carries no source information, so its TLP does not count.
    """
    return TLP.most_restrictive((f.tlp for f in findings if f.status == "ok"), TLP.CLEAR)


def aggregate_verdict(findings: Iterable[Finding], config: VerdictConfig) -> Verdict:
    """One verdict for the lookup (FR-ENG-04). Only successful findings count."""
    ok = [f for f in findings if f.status == "ok"]
    if not ok:
        return Verdict.UNKNOWN
    if config.strategy == "worst":
        return max((f.verdict for f in ok), key=lambda v: v.severity)
    weighted = [
        (config.weights.get(f.provider, 1.0), f.verdict)
        for f in ok
        if f.verdict is not Verdict.UNKNOWN
    ]
    total = sum(weight for weight, _ in weighted)
    if total <= 0:
        return Verdict.UNKNOWN
    score = sum(weight * verdict.severity for weight, verdict in weighted) / total
    if score >= 2.5:
        return Verdict.MALICIOUS
    if score >= 1.5:
        return Verdict.SUSPICIOUS
    return Verdict.HARMLESS


class Engine:
    def __init__(
        self,
        settings: Settings,
        functions: LookupSet,
        providers: Mapping[str, BaseProvider],
        results: ResultStore,
        reply_cache: ReplyCache | None = None,
    ) -> None:
        self.settings = settings
        self.functions = functions
        self.providers = dict(providers)
        self.results = results
        self.reply_cache = reply_cache
        """The persistent reply cache (Redis, ADR-0014); None when RAVN_REDIS_URL is unset."""

        self._hash_aliases: dict[tuple[IoCType, str], LookupResult] = {}
        """Sibling hashes of files already looked up in this process, mapped to their result."""

    def query_tlp(self, requested: str | None) -> TLP:
        """The TLP of a question: the requested label, else RAVN_DEFAULT_QUERY_TLP."""
        if requested:
            return TLP.parse(requested)
        return self.settings.default_query_tlp

    # --- running lookups

    def definition(self, request: Request) -> LookupDef:
        """The function the request names, or a refusal (raises)."""
        definition = self.functions.get(request.kind, request.lookup)
        if definition is None:
            raise self._refuse("Unknown lookup function.", "unknown")
        if definition.kind == "scan" and request.query_tlp >= SUBMIT_BLOCKED_FROM:
            raise self._refuse(
                "Scans are never submitted for queries labelled {tlp} or higher.",
                "opsec",
                tlp=SUBMIT_BLOCKED_FROM.label,
            )
        return definition

    def lookup_refs(self, definition: LookupDef) -> list[ProviderRef]:
        """A scan looks up with the sources of the lookup function that shares its name."""
        if definition.kind == "lookup":
            return definition.providers
        base = self.functions.lookups.get(definition.name)
        return [] if base is None else base.providers

    def targets(self, definition: LookupDef, raw_value: str) -> list[IoC]:
        """One indicator, or every address of a CIDR block or range (FR-IOC-06).

        An address function expands the input, so one question can cover several addresses.
        Raises `IoCError` when the value is unusable or expands past the configured cap.
        """
        if set(definition.accepts) & IP_TYPES:
            return parse_ip_targets(raw_value, self.settings.cidr_max_addresses)
        return [parse_ioc(raw_value, definition.accepts)]

    def prepare(self, request: Request, raw_value: str) -> Prepared:
        """Check OPSEC and input before any work starts (raises on refusal)."""
        definition = self.definition(request)
        return Prepared(
            definition=definition,
            refs=self.lookup_refs(definition),
            ioc=parse_ioc(raw_value, definition.accepts),
            request=request,
        )

    async def run(self, request: Request, raw_value: str) -> LookupResult:
        return await self.execute(self.prepare(request, raw_value))

    async def run_targets(
        self, request: Request, targets: Sequence[IoC], *, on_finding: OnFinding | None = None
    ) -> list[LookupResult]:
        """One result per distinct target, e.g. every address in a CIDR block (FR-IOC-06).

        Duplicate input items are removed before any work starts. Targets run in series, so
        when a hash lookup reveals the file's sibling hashes, a later target that is one of
        them is answered from the same result instead of costing new provider calls.

        `on_finding` (ADR-0019) is awaited with every finding the moment its provider answers,
        including cached and skipped ones, so a caller can stream answers as they arrive.
        """
        definition = self.definition(request)
        refs = self.lookup_refs(definition)
        results: list[LookupResult] = []
        seen: set[tuple[IoCType, str]] = set()
        for ioc in targets:
            if (ioc.type, ioc.value) in seen:
                continue
            seen.add((ioc.type, ioc.value))
            prepared = Prepared(definition=definition, refs=refs, ioc=ioc, request=request)
            results.append(await self.execute(prepared, on_finding=on_finding))
        return results

    async def execute(
        self, prepared: Prepared, *, on_finding: OnFinding | None = None
    ) -> LookupResult:
        definition, ioc, request = prepared.definition, prepared.ioc, prepared.request
        started, clock = utcnow(), time.monotonic()
        cache_key = self._reply_key(definition, ioc, request)
        cached = await self._cached_findings(cache_key, ioc) if cache_key is not None else None
        if cached is None and ioc.type in HASH_TYPES:
            alias = self._hash_aliases.get((ioc.type, ioc.value))
            if alias is not None and (alias.ioc.type, alias.ioc.value) != (ioc.type, ioc.value):
                # Another hash of the same file was already looked up: reuse its findings.
                cached = alias.findings
        if cached is not None:
            findings = [f.model_copy(update={"ioc": ioc, "cached": True}) for f in cached]
            if on_finding is not None:
                for finding in findings:
                    await on_finding(finding)
            result = self._build_result(definition, ioc, request, findings, started)
            await self.results.save(result)
            log.info(
                "lookup served from the cache",
                extra={"result_id": result.id, "ioc": ioc.value},
            )
            return result

        findings = await self._fan_out(
            definition,
            prepared.refs,
            ioc,
            request,
            submit=False,
            use_cache=request.use_cache,
            on_finding=on_finding,
        )
        # A scan only submits when no source already had an answer (ADR-0010).
        if definition.kind == "scan" and not any(f.status == "ok" for f in findings):
            findings = [
                *findings,
                *await self._fan_out(
                    definition, definition.submit, ioc, request, submit=True, on_finding=on_finding
                ),
            ]
        if cache_key is not None:
            await self._store_reply(cache_key, findings)
        result = self._build_result(definition, ioc, request, findings, started)
        if ioc.type in HASH_TYPES:
            await self._register_hash_aliases(result, prepared.refs)
        await self.results.save(result)
        LOOKUP_RUNS.labels(lookup=definition.name, verdict=result.verdict.value).inc()
        LOOKUP_DURATION.labels(lookup=definition.name).observe(time.monotonic() - clock)
        log.notice(
            "lookup executed",
            extra={
                "lookup": definition.name,
                "kind": definition.kind,
                "ioc_type": ioc.type.value,
                "verdict": result.verdict.value,
                "result_id": result.id,
            },
        )
        log.info("lookup indicator", extra={"result_id": result.id, "ioc": ioc.value})
        return result

    def _build_result(
        self,
        definition: LookupDef,
        ioc: IoC,
        request: Request,
        findings: list[Finding],
        started: datetime,
    ) -> LookupResult:
        return LookupResult(
            id=str(uuid.uuid7()),
            lookup=definition.name,
            ioc=ioc,
            request=request,
            findings=findings,
            verdict=aggregate_verdict(findings, definition.verdict),
            tlp=result_tlp(findings),
            started_at=started,
            finished_at=utcnow(),
        )

    def _reply_key(self, definition: LookupDef, ioc: IoC, request: Request) -> str | None:
        """The Redis key this reply is cached under, or None when it is not cached.

        Only lookups are cached: a scan may submit, and submitting must always go out
        (ADR-0010). A call with `use_cache=False` (`no_cache` on the API) bypasses the
        reply cache entirely — nothing is read from it and nothing is written to it.
        """
        if self.reply_cache is None or not request.use_cache or definition.kind != "lookup":
            return None
        return self.reply_cache.reply_key("lookup", definition.name, ioc)

    async def _cached_findings(self, cache_key: str, ioc: IoC) -> list[Finding] | None:
        """The reply from the Redis cache: its own key first, then the hash lookup index."""
        if self.reply_cache is None:
            return None
        findings = await self.reply_cache.get_reply(cache_key)
        if findings is None and ioc.type in HASH_TYPES:
            findings = await self.reply_cache.indexed_replies(ioc) or None
        return findings

    async def _store_reply(self, cache_key: str, findings: list[Finding]) -> None:
        """Cache one reply: long when a source answered, much less when the lookup failed.

        Every hash a source reported in the reply is added to the cache's lookup index,
        so a later hash lookup can be answered from this reply (FR-ENG-14).
        """
        if self.reply_cache is None:
            return
        valid = any(f.status in ("ok", "not_found") for f in findings)
        ttl = self.settings.cache_ttl if valid else self.settings.cache_error_ttl
        await self.reply_cache.set_reply(cache_key, findings, ttl, related_hashes(findings))

    async def _register_hash_aliases(
        self, result: LookupResult, refs: Sequence[ProviderRef]
    ) -> None:
        """Remember the sibling hashes of a looked-up file and seed each provider's cache
        with them, so a later lookup of any of those hashes is a cache hit, not an API call."""
        params = {ref.name: ref.params for ref in refs}
        for sibling in related_hashes(result.findings):
            if (sibling.type, sibling.value) == (result.ioc.type, result.ioc.value):
                continue
            self._hash_aliases.setdefault((sibling.type, sibling.value), result)
            for finding in result.findings:
                provider = self.providers.get(finding.provider)
                if provider is None or provider.cache is None:
                    continue
                key = Cache.key(provider.name, sibling, params.get(provider.name, {}))
                await provider.cache.set(
                    key, finding.model_copy(update={"ioc": sibling}), provider.ttl
                )

    async def _fan_out(
        self,
        definition: LookupDef,
        refs: Sequence[ProviderRef],
        ioc: IoC,
        request: Request,
        *,
        submit: bool,
        use_cache: bool = True,
        on_finding: OnFinding | None = None,
    ) -> list[Finding]:
        """Ask every provider of the pass in parallel, keeping the file's order (FR-ENG-02/03).

        With `on_finding` set, each finding is also awaited on the hook the moment its task
        completes (ADR-0019), so a caller can stream answers in completion order; the returned
        list keeps the file's order either way."""
        slots: list[list[Finding] | tuple[BaseProvider, asyncio.Task[list[Finding]]]] = []
        for ref in refs:
            provider = self.providers.get(ref.name)
            if provider is None:
                if not ref.optional:
                    slots.append([_disabled(ref.name, ioc)])
                continue
            if not provider.supports(ioc.type):
                continue
            if not provider.is_configured():
                if not ref.optional:
                    slots.append([provider.skipped(ioc, provider.unconfigured_reason())])
                continue
            if provider.discloses_query and request.query_tlp >= SUBMIT_BLOCKED_FROM:
                slots.append(
                    [
                        provider.skipped(
                            ioc, "skipped because of the query's TLP", type=ErrorType.OPSEC
                        )
                    ]
                )
                continue
            if submit:
                # Submitting is never cached and ignores use_cache (ADR-0010).
                slots.append((provider, asyncio.create_task(provider.run_submit(ioc, ref.params))))
            else:
                slots.append(
                    (
                        provider,
                        asyncio.create_task(provider.run(ioc, ref.params, use_cache=use_cache)),
                    )
                )

        running = [slot[1] for slot in slots if isinstance(slot, tuple)]
        drained: dict[asyncio.Task[list[Finding]], list[Finding]] = {}
        if running:
            timeout = definition.timeout_seconds or self.settings.lookup_timeout_seconds
            if on_finding is None:
                await asyncio.wait(running, timeout=timeout)
            else:
                by_task = {slot[1]: slot[0] for slot in slots if isinstance(slot, tuple)}
                await self._drain(by_task, timeout, ioc, drained, on_finding)
        findings: list[Finding] = []
        for slot in slots:
            if isinstance(slot, list):
                findings.extend(slot)
                if on_finding is not None:
                    for finding in slot:
                        await on_finding(finding)
                continue
            provider, job = slot
            if on_finding is not None and job in drained:
                # Already emitted by _drain as it completed.
                findings.extend(drained[job])
                continue
            group = self._settle_task(provider, job, ioc)
            findings.extend(group)
            if on_finding is not None:
                for finding in group:
                    await on_finding(finding)
        return findings

    async def _drain(
        self,
        by_task: Mapping[asyncio.Task[list[Finding]], BaseProvider],
        timeout_seconds: float,
        ioc: IoC,
        drained: dict[asyncio.Task[list[Finding]], list[Finding]],
        on_finding: OnFinding,
    ) -> None:
        """Await the provider tasks inside the overall timeout, emitting each finding on
        `on_finding` as soon as its task completes (ADR-0019). Tasks still pending when the
        timeout expires are left for `_settle_task`, which marks them as timeouts."""
        pending = set(by_task)
        deadline = time.monotonic() + timeout_seconds
        while pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            done, pending = await asyncio.wait(
                pending, timeout=remaining, return_when=asyncio.FIRST_COMPLETED
            )
            for task in done:
                provider = by_task[task]
                group = self._settle_task(provider, task, ioc)
                drained[task] = group
                for finding in group:
                    await on_finding(finding)

    @staticmethod
    def _settle_task(
        provider: BaseProvider, job: asyncio.Task[list[Finding]], ioc: IoC
    ) -> list[Finding]:
        """The findings of one finished (or expired) provider task, whatever happened."""
        if not job.done():
            job.cancel()
            return [provider.timeout_finding(ioc)]
        if job.exception() is not None:
            log.error(
                "provider raised",
                extra={"provider": provider.name},
                exc_info=job.exception(),
            )
            return [provider.error(ioc, "internal error", type=ErrorType.INTERNAL)]
        return job.result()

    @staticmethod
    def _refuse(message: str, reason: str, **params: str) -> LookupRefusedError:
        REFUSALS.labels(reason=reason).inc()
        return LookupRefusedError(message, reason, **params)


def _disabled(name: str, ioc: IoC) -> Finding:
    return Finding(
        provider=name,
        provider_name=name,
        ioc=ioc,
        status="skipped",
        error=ErrorInfo(type=ErrorType.DISABLED, message="disabled by configuration"),
        tlp=TLP.CLEAR,
        fetched_at=utcnow(),
    )
