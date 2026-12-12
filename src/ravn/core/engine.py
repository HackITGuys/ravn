"""The lookup engine (docs/architecture.md §6). Every interface runs lookups through here.

There is no access control (ADR-0006): everyone who can reach Ravn may run every lookup and
sees every finding, whatever its TLP. The query TLP still keeps sensitive questions away
from services that publish what they are asked, and away from scan sources.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from ravn.config import Settings
from ravn.core.ioc import parse_ioc, parse_ip_targets
from ravn.core.lookups import LookupDef, LookupSet, ProviderRef, VerdictConfig
from ravn.core.models import IP_TYPES, Finding, IoC, LookupResult, Request, Verdict
from ravn.core.stores import ResultStore
from ravn.intel.tlp import TLP
from ravn.logging import get_logger
from ravn.metrics import LOOKUP_DURATION, LOOKUP_RUNS, REFUSALS
from ravn.providers.base import BaseProvider
from ravn.util import utcnow

log = get_logger(__name__)

SUBMIT_BLOCKED_FROM = TLP.AMBER
"""Queries at this TLP or higher never reach submit sources or `discloses_query` sources."""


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
    ) -> None:
        self.settings = settings
        self.functions = functions
        self.providers = dict(providers)
        self.results = results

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

    async def run_targets(self, request: Request, targets: Sequence[IoC]) -> list[LookupResult]:
        """One result per pre-parsed target, e.g. every address in a CIDR block (FR-IOC-06)."""
        definition = self.definition(request)
        refs = self.lookup_refs(definition)
        prepared = [
            Prepared(definition=definition, refs=refs, ioc=ioc, request=request) for ioc in targets
        ]
        return [await self.execute(item) for item in prepared]

    async def execute(self, prepared: Prepared) -> LookupResult:
        definition, ioc, request = prepared.definition, prepared.ioc, prepared.request
        started, clock = utcnow(), time.monotonic()
        findings = await self._fan_out(definition, prepared.refs, ioc, request, submit=False)
        # A scan only submits when no source already had an answer (ADR-0010).
        if definition.kind == "scan" and not any(f.status == "ok" for f in findings):
            findings = [
                *findings,
                *await self._fan_out(definition, definition.submit, ioc, request, submit=True),
            ]
        result = LookupResult(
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

    async def _fan_out(
        self,
        definition: LookupDef,
        refs: Sequence[ProviderRef],
        ioc: IoC,
        request: Request,
        *,
        submit: bool,
    ) -> list[Finding]:
        """Ask every provider of the pass in parallel, keeping the file's order (FR-ENG-02/03)."""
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
                slots.append([provider.skipped(ioc, "skipped because of the query's TLP")])
                continue
            run = provider.run_submit if submit else provider.run
            slots.append((provider, asyncio.create_task(run(ioc, ref.params))))

        running = [slot[1] for slot in slots if isinstance(slot, tuple)]
        if running:
            timeout = definition.timeout_seconds or self.settings.lookup_timeout_seconds
            await asyncio.wait(running, timeout=timeout)
        findings: list[Finding] = []
        for slot in slots:
            if isinstance(slot, list):
                findings.extend(slot)
                continue
            provider, job = slot
            if not job.done():
                job.cancel()
                findings.append(provider.timeout_finding(ioc))
            elif job.exception() is not None:
                log.error(
                    "provider raised",
                    extra={"provider": provider.name},
                    exc_info=job.exception(),
                )
                findings.append(provider.error(ioc, "internal error"))
            else:
                findings.extend(job.result())
        return findings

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
        error="disabled by configuration",
        tlp=TLP.CLEAR,
        fetched_at=utcnow(),
    )
