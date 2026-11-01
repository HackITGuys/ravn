"""The task engine (docs/architecture.md §6). Every interface runs tasks through here."""

from __future__ import annotations

import asyncio
import time
import uuid
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field

from ravn.config import Settings
from ravn.core.access import AccessPolicy, Team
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
    """The request is not allowed. `msgid` is an English message for the user."""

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
    team: Team | None


@dataclass
class TLPOutcome:
    visible: list[Finding] = field(default_factory=list)
    private: list[Finding] = field(default_factory=list)
    withheld: dict[TLP, int] = field(default_factory=dict)


def apply_tlp(findings: Iterable[Finding], team: Team | None) -> TLPOutcome:
    """THE single TLP enforcement point (FR-TLP-03, FR-TLP-07).

    Findings at or below the team's ceiling are visible. Above it they go privately to the
    requester when the team allows that, and are otherwise withheld (only counted).
    Without a team (DMs, unmatched channels) the ceiling is CLEAR.

    Rows without data (not found, skipped, error, timeout) carry no source information, so
    they are always visible: counting them as "withheld" would suggest data that is not there.
    """
    ceiling = team.max_tlp if team else TLP.CLEAR
    private_allowed = bool(team and team.ephemeral_above_ceiling)
    outcome = TLPOutcome()
    withheld: Counter[TLP] = Counter()
    for finding in findings:
        if finding.status != "ok" or finding.tlp <= ceiling:
            outcome.visible.append(finding)
        elif private_allowed:
            outcome.private.append(finding)
        else:
            withheld[finding.tlp] += 1
    outcome.withheld = dict(withheld)
    return outcome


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
    """IoCs for which this team has no matching task."""


class Engine:
    def __init__(
        self,
        settings: Settings,
        tasks: Mapping[str, TaskDef],
        providers: Mapping[str, BaseProvider],
        policy: AccessPolicy,
        results: ResultStore,
    ) -> None:
        self.settings = settings
        self.tasks = dict(tasks)
        self.providers = dict(providers)
        self.policy = policy
        self.results = results

    # --- access

    def allowed(self, team: Team | None, name: str) -> bool:
        known = name in self.tasks or name in SYSTEM_COMMANDS
        return known and self.policy.allowed(team, name)

    def tasks_for(self, team: Team | None) -> list[TaskDef]:
        return [task for task in self.tasks.values() if self.policy.allowed(team, task.name)]

    def query_tlp(self, team: Team | None, requested: str | None) -> TLP:
        if requested:
            return TLP.parse(requested)
        if team and team.default_query_tlp:
            return team.default_query_tlp
        return self.settings.default_query_tlp

    # --- running tasks

    def prepare(self, request: Request, raw_value: str) -> Prepared:
        """Check access, OPSEC and input before any work starts (raises on refusal)."""
        task = self.tasks.get(request.task)
        team = self.policy.team(request.team)
        if task is None:
            raise self._refuse(N_("Unknown command."), "unknown")
        if not self.policy.allowed(team, task.name):
            raise self._refuse(N_("This command is not available here."), "access")
        if task.kind == "submit" and request.query_tlp >= SUBMIT_BLOCKED_FROM:
            raise self._refuse(
                N_("Queries labelled {tlp} or higher are never submitted to other services."),
                "opsec",
                tlp=SUBMIT_BLOCKED_FROM.label,
            )
        ioc = parse_ioc(raw_value, task.accepts)
        return Prepared(task=task, ioc=ioc, request=request, team=team)

    async def run(self, request: Request, raw_value: str) -> TaskResult:
        return await self.execute(self.prepare(request, raw_value))

    async def execute(self, prepared: Prepared) -> TaskResult:
        task, ioc, request = prepared.task, prepared.ioc, prepared.request
        started, clock = utcnow(), time.monotonic()
        findings = await self._fan_out(prepared)
        outcome = apply_tlp(findings, prepared.team)
        result = TaskResult(
            id=str(uuid.uuid7()),
            task=task.name,
            ioc=ioc,
            request=request,
            findings=outcome.visible,
            private_findings=outcome.private,
            withheld=outcome.withheld,
            verdict=aggregate_verdict(outcome.visible, task.verdict),
            # Only findings with data count: an empty "no data" row carries no information.
            tlp=TLP.most_restrictive(
                (f.tlp for f in outcome.visible if f.status == "ok"), TLP.CLEAR
            ),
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
                "team": request.team,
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
        team = self.policy.team(request.team)
        if not self.policy.allowed(team, "extract"):
            raise self._refuse(N_("This command is not available here."), "access")
        iocs, skipped = extract_iocs(text, self.settings.extract_max_iocs)
        prepared: list[Prepared] = []
        unsupported: list[IoC] = []
        for ioc in iocs:
            name = EXTRACT_TASKS.get(ioc.type)
            task = self.tasks.get(name) if name else None
            if task is None or task.kind != "lookup" or not self.policy.allowed(team, task.name):
                unsupported.append(ioc)
                continue
            prepared.append(
                Prepared(
                    task=task,
                    ioc=ioc,
                    team=team,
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
