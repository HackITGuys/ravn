"""The task engine (docs/architecture.md §6). Every interface runs tasks through here.

There is no access control (ADR-0006): everyone who can reach Ravn may run every task and
sees every finding, whatever its TLP. The query TLP still keeps sensitive questions away
from services that publish what they are asked.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from ravn.config import Settings
from ravn.core.ioc import extract_iocs, parse_ioc
from ravn.core.models import Finding, IoC, IoCType, Request, TaskResult, Verdict
from ravn.core.stores import ResultStore
from ravn.core.tasks import SYSTEM_COMMANDS, TaskDef, VerdictConfig
from ravn.i18n import N_
from ravn.intel.tlp import TLP
from ravn.logging import get_logger
from ravn.metrics import REFUSALS, TASK_DURATION, TASK_RUNS
from ravn.providers.base import BaseProvider
from ravn.util import utcnow

log = get_logger(__name__)

SUBMIT_BLOCKED_FROM = TLP.AMBER
"""Queries at this TLP or higher never reach submit tasks or `discloses_query` sources."""

EXTRACT_TASKS = {
    IoCType.IPV4: "ip",
    IoCType.IPV6: "ip",
    IoCType.DOMAIN: "domain",
    IoCType.URL: "url",
    IoCType.MD5: "hash",
    IoCType.SHA1: "hash",
    IoCType.SHA256: "hash",
    IoCType.SHA512: "hash",
    IoCType.CVE: "cve",
    IoCType.ATTACK: "attack",
    IoCType.EMAIL: "email",
    IoCType.BTC: "btc",
}
EXTRACT_CONCURRENCY = 3


class TaskRefusedError(Exception):
    """The request cannot run (unknown task, OPSEC). `msgid` is an English message for the user."""

    def __init__(self, msgid: str, reason: str, **params: str) -> None:
        super().__init__(msgid)
        self.msgid = msgid
        self.reason = reason
        self.params = params


@dataclass(frozen=True)
class Prepared:
    task: TaskDef
    ioc: IoC
    request: Request


def result_tlp(findings: Iterable[Finding]) -> TLP:
    """The label of the whole result: the most restrictive TLP among findings with data.

    An empty "no data" row carries no source information, so its TLP does not count.
    """
    return TLP.most_restrictive((f.tlp for f in findings if f.status == "ok"), TLP.CLEAR)


def aggregate_verdict(findings: Iterable[Finding], config: VerdictConfig) -> Verdict:
    """One verdict for the task (FR-ENG-04). Only successful findings count."""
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


@dataclass
class ExtractResult:
    results: list[TaskResult]
    skipped: int
    """IoCs beyond RAVN_EXTRACT_MAX_IOCS."""
    unsupported: list[IoC]
    """IoCs for which there is no lookup task (e.g. phase-2 types)."""


class Engine:
    def __init__(
        self,
        settings: Settings,
        tasks: Mapping[str, TaskDef],
        providers: Mapping[str, BaseProvider],
        results: ResultStore,
    ) -> None:
        self.settings = settings
        self.tasks = dict(tasks)
        self.providers = dict(providers)
        self.results = results

    def known(self, name: str) -> bool:
        return name in self.tasks or name in SYSTEM_COMMANDS

    def query_tlp(self, requested: str | None) -> TLP:
        """The TLP of a question: the requested label, else RAVN_DEFAULT_QUERY_TLP."""
        if requested:
            return TLP.parse(requested)
        return self.settings.default_query_tlp

    # --- running tasks

    def prepare(self, request: Request, raw_value: str) -> Prepared:
        """Check OPSEC and input before any work starts (raises on refusal)."""
        task = self.tasks.get(request.task)
        if task is None:
            raise self._refuse(N_("Unknown command."), "unknown")
        if task.kind == "submit" and request.query_tlp >= SUBMIT_BLOCKED_FROM:
            raise self._refuse(
                N_("Queries labelled {tlp} or higher are never submitted to other services."),
                "opsec",
                tlp=SUBMIT_BLOCKED_FROM.label,
            )
        ioc = parse_ioc(raw_value, task.accepts)
        return Prepared(task=task, ioc=ioc, request=request)

    async def run(self, request: Request, raw_value: str) -> TaskResult:
        return await self.execute(self.prepare(request, raw_value))

    async def execute(self, prepared: Prepared) -> TaskResult:
        task, ioc, request = prepared.task, prepared.ioc, prepared.request
        started, clock = utcnow(), time.monotonic()
        findings = await self._fan_out(prepared)
        result = TaskResult(
            id=str(uuid.uuid7()),
            task=task.name,
            ioc=ioc,
            request=request,
            findings=findings,
            verdict=aggregate_verdict(findings, task.verdict),
            tlp=result_tlp(findings),
            started_at=started,
            finished_at=utcnow(),
        )
        await self.results.save(result)
        TASK_RUNS.labels(task=task.name, verdict=result.verdict.value).inc()
        TASK_DURATION.labels(task=task.name).observe(time.monotonic() - clock)
        context = request.context
        log.notice(
            "task executed",
            extra={
                "platform": request.platform,
                "guild": context.guild_id,
                "channel": context.channel_id,
                "user": request.user_id,
                "task": task.name,
                "ioc_type": ioc.type.value,
                "verdict": result.verdict.value,
                "result_id": result.id,
            },
        )
        log.info("task indicator", extra={"result_id": result.id, "ioc": ioc.value})
        return result

    async def _fan_out(self, prepared: Prepared) -> list[Finding]:
        """Ask every provider of the task in parallel, keeping the task's order (FR-ENG-02/03)."""
        task, ioc, request = prepared.task, prepared.ioc, prepared.request
        slots: list[list[Finding] | tuple[BaseProvider, asyncio.Task[list[Finding]]]] = []
        for ref in task.providers:
            provider = self.providers.get(ref.name)
            if provider is None:
                if not ref.optional:
                    slots.append([_disabled(ref.name, ioc)])
                continue
            if not provider.supports(ioc.type):
                continue
            if not provider.is_configured():
                if not ref.optional:
                    slots.append([provider.skipped(ioc, N_("not configured"))])
                continue
            if provider.discloses_query and request.query_tlp >= SUBMIT_BLOCKED_FROM:
                slots.append([provider.skipped(ioc, N_("skipped because of the query's TLP"))])
                continue
            slots.append((provider, asyncio.create_task(provider.run(ioc, ref.params))))

        running = [slot[1] for slot in slots if isinstance(slot, tuple)]
        if running:
            timeout = task.timeout_seconds or self.settings.task_timeout_seconds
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
                    "provider raised", extra={"provider": provider.name}, exc_info=job.exception()
                )
                findings.append(provider.error(ioc, N_("internal error")))
            else:
                findings.extend(job.result())
        return findings

    async def extract(self, request: Request, text: str) -> ExtractResult:
        """Find every IoC in a text and run the matching lookup task for each (FR-IOC-05)."""
        iocs, skipped = extract_iocs(text, self.settings.extract_max_iocs)
        prepared: list[Prepared] = []
        unsupported: list[IoC] = []
        for ioc in iocs:
            name = EXTRACT_TASKS.get(ioc.type)
            task = self.tasks.get(name) if name else None
            if task is None or task.kind != "lookup":
                unsupported.append(ioc)
                continue
            prepared.append(
                Prepared(
                    task=task,
                    ioc=ioc,
                    request=request.model_copy(update={"task": task.name}),
                )
            )
        semaphore = asyncio.Semaphore(EXTRACT_CONCURRENCY)

        async def run_one(item: Prepared) -> TaskResult:
            async with semaphore:
                return await self.execute(item)

        results = list(await asyncio.gather(*(run_one(p) for p in prepared)))
        return ExtractResult(results=results, skipped=skipped, unsupported=unsupported)

    @staticmethod
    def _refuse(msgid: str, reason: str, **params: str) -> TaskRefusedError:
        REFUSALS.labels(reason=reason).inc()
        return TaskRefusedError(msgid, reason, **params)


def _disabled(name: str, ioc: IoC) -> Finding:
    return Finding(
        provider=name,
        provider_name=name,
        ioc=ioc,
        status="skipped",
        error=N_("disabled by configuration"),
        tlp=TLP.CLEAR,
        fetched_at=utcnow(),
    )
