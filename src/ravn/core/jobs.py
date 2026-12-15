"""Asynchronous tasks: one request, many lookups, one published event log (ADR-0010, ADR-0011).

A task is not a lookup. Two endpoints create one:

- `POST /v1/tasks` hands Ravn a block of text, and Ravn maps every indicator in it to the
  lookup function that answers it (`kind: bulk`).
- `POST /v1/scan/{function}` hands Ravn one indicator to look up and, if nothing is known,
  to submit for a new scan (`kind: scan`). The task finishes as soon as the submission is
  accepted; the vendor's own scan id and link are in the finding.

Either way the caller gets a UUIDv4 back while the work runs. Progress is readable while it
runs (`GET /v1/tasks/{id}`); the tasks themselves stay in SQLite, and every step is appended to
the event log (`GET /v1/tasks/{id}/events`) — in Redis when `RAVN_REDIS_URL` is set, else in the
SQLite `task_events` table as the fallback (ADR-0015). Subscribers consume that log.
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Iterable, Sequence
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, computed_field

from ravn.config import Settings
from ravn.core.db import Database
from ravn.core.engine import Engine, LookupRefusedError
from ravn.core.events import EventKind, EventLog, EventStore, SqliteEventLog, TaskEvent
from ravn.core.ioc import IoCError, extract_iocs
from ravn.core.lookups import LookupDef, LookupSet
from ravn.core.models import HASH_TYPES, IoC, Origin, Request
from ravn.core.subscribers import Publisher
from ravn.intel.tlp import TLP
from ravn.logging import get_logger
from ravn.metrics import JOB_RUNS
from ravn.util import utcnow

# `EventKind` and `TaskEvent` live in core/events.py; jobs.py imports them for its own use.

log = get_logger(__name__)

JOB_CONCURRENCY = 3
"""Lookups one task runs at a time, so a bulk job stays inside provider rate limits."""


class JobKind(StrEnum):
    BULK = "bulk"
    """Many indicators from a block of text, each answered by a lookup function."""
    SCAN = "scan"
    """One indicator, looked up and then submitted when no source had a report."""


class JobState(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    FINISHED = "finished"
    FAILED = "failed"

    @property
    def open(self) -> bool:
        """Whether the task is still going: what `GET /v1/tasks` lists by default."""
        return self in (JobState.QUEUED, JobState.RUNNING)


class TargetState(StrEnum):
    PENDING = "pending"
    RUNNING = "running"
    FINISHED = "finished"
    UNSUPPORTED = "unsupported"
    FAILED = "failed"


class Target(BaseModel):
    """One indicator inside a task, and how far its lookup got."""

    id: str
    """UUIDv4. Every target is its own handle, and every event refers to it by this."""
    value: str
    ioc_type: str
    lookup: str | None = None
    state: TargetState = TargetState.PENDING
    result_id: str | None = None
    error: str | None = None


class Job(BaseModel):
    id: str
    """UUIDv4: the handle the caller polls and the identifier in every event."""
    kind: JobKind = JobKind.BULK
    state: JobState = JobState.QUEUED
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    query_tlp: TLP = TLP.GREEN
    text: str = ""
    """The text of a bulk task, echoed back for traceability. Empty for a scan."""
    targets: list[Target] = []
    skipped: int = 0
    """Indicators dropped because of RAVN_TASK_MAX_IOCS."""
    subscribers: list[str] = []
    error: str | None = None
    use_cache: bool = True
    """False when the request set `no_cache`: the lookups of this task bypass the caches."""

    origin: Origin | None = None
    """Where a bot asked from (channel, thread, message), so a response subscriber can answer
    inline there when the task finishes (ADR-0020). Null for plain API calls."""

    @computed_field  # type: ignore[prop-decorator]
    @property
    def counts(self) -> dict[str, int]:
        """How many targets are in each state, for a caller following the task."""
        counts: dict[str, int] = {state.value: 0 for state in TargetState}
        for target in self.targets:
            counts[target.state.value] += 1
        return counts

    @property
    def request_kind(self) -> Literal["lookup", "scan"]:
        """Which engine pass the targets run: a bulk task always looks up."""
        return "scan" if self.kind is JobKind.SCAN else "lookup"


class TaskStore:
    """Tasks in SQLite; their event log in Redis when it is configured, else in the
    `task_events` table (ADR-0015): two backends, one active at a time."""

    def __init__(
        self,
        db: Database,
        events: EventLog | None,
        retention: timedelta,
        event_retention: timedelta,
    ) -> None:
        self._db = db
        self._events: EventStore = events if events is not None else SqliteEventLog(db)
        """The active event-log backend: Redis if configured, the SQLite fallback if not."""

        self._retention = retention
        self._event_retention = event_retention

    async def save(self, job: Job) -> None:
        now = time.time()
        await self._db.execute(
            "INSERT INTO tasks (id, created_at, updated_at, state, payload) VALUES (?, ?, ?, ?, ?)"
            " ON CONFLICT(id) DO UPDATE SET updated_at = excluded.updated_at,"
            " state = excluded.state, payload = excluded.payload",
            (job.id, now, now, job.state.value, job.model_dump_json()),
        )

    async def get(self, task_id: str) -> Job | None:
        row = await self._db.fetchone("SELECT payload FROM tasks WHERE id = ?", (task_id,))
        return None if row is None else Job.model_validate_json(row["payload"])

    async def recent(self, states: Iterable[JobState], limit: int = 100) -> list[Job]:
        wanted = [state.value for state in states]
        if not wanted:
            return []
        # The placeholders are generated here, never taken from the caller: no injection risk.
        placeholders = ",".join("?" * len(wanted))
        rows = await self._db.fetchall(
            f"SELECT payload FROM tasks WHERE state IN ({placeholders})"  # noqa: S608
            " ORDER BY created_at DESC LIMIT ?",
            (*wanted, limit),
        )
        return [Job.model_validate_json(row["payload"]) for row in rows]

    async def append(self, task_id: str, kind: EventKind, payload: dict[str, Any]) -> TaskEvent:
        """Append one event to the task's log: Redis when configured, else SQLite (ADR-0015)."""
        return await self._events.append(task_id, kind, payload)

    async def events(self, task_id: str, after: int = 0, limit: int = 200) -> list[TaskEvent]:
        return await self._events.read(task_id, after, limit)

    async def purge(self) -> None:
        """Drop expired tasks from SQLite and their event logs from the active backend.

        Redis event keys also expire on their own (every append refreshes the key's TTL);
        the SQLite backend needs its rows deleted explicitly.
        """
        task_cutoff = time.time() - self._retention.total_seconds()
        event_cutoff = time.time() - self._event_retention.total_seconds()
        rows = await self._db.fetchall("SELECT id FROM tasks WHERE created_at < ?", (task_cutoff,))
        await self._events.purge((str(row["id"]) for row in rows), event_cutoff)
        await self._db.execute("DELETE FROM tasks WHERE created_at < ?", (task_cutoff,))


class TaskRunner:
    """Turns a request into a background job and drives it to a final state."""

    def __init__(
        self,
        settings: Settings,
        functions: LookupSet,
        engine: Engine,
        store: TaskStore,
        publisher: Publisher,
    ) -> None:
        self.settings = settings
        self.functions = functions
        self.engine = engine
        self.store = store
        self.publisher = publisher
        self._wakeups: dict[str, asyncio.Event] = {}
        self._running: set[asyncio.Task[None]] = set()

    # --- creating one

    def create_task(
        self,
        text: str,
        query_tlp: TLP,
        subscribers: Sequence[str] = (),
        origin: Origin | None = None,
    ) -> Job:
        """Plan a bulk task and start it. Returns at once with the id (FR-ENG-07)."""
        iocs, skipped = extract_iocs(text, self.settings.task_max_iocs)
        targets: list[Target] = []
        for ioc in iocs:
            definition = self.functions.function_for(ioc.type)
            targets.append(
                Target(
                    id=str(uuid.uuid4()),
                    value=ioc.value,
                    ioc_type=ioc.type.value,
                    lookup=definition.name if definition else None,
                    state=TargetState.PENDING if definition else TargetState.UNSUPPORTED,
                    error=None
                    if definition
                    else f"no lookup function accepts {ioc.type.value} values",
                )
            )
        return self._start(
            Job(
                id=str(uuid.uuid4()),
                kind=JobKind.BULK,
                created_at=utcnow(),
                query_tlp=query_tlp,
                text=text,
                targets=targets,
                skipped=skipped,
                subscribers=list(subscribers),
                origin=origin,
            )
        )

    def create_scan(
        self,
        definition: LookupDef,
        ioc: IoC,
        query_tlp: TLP,
        subscribers: Sequence[str] = (),
        use_cache: bool = True,
        origin: Origin | None = None,
    ) -> Job:
        """Start a scan task for one indicator (ADR-0011).

        The definition and the indicator are validated by the caller, so a scan that cannot
        run is a 403 or a 422 on the request rather than a task that fails later. The task
        finishes as soon as the submission is accepted: the vendor's own scan id and link are
        in the finding, and chasing them is the caller's decision.
        """
        target = Target(
            id=str(uuid.uuid4()),
            value=ioc.value,
            ioc_type=ioc.type.value,
            lookup=definition.name,
        )
        return self._start(
            Job(
                id=str(uuid.uuid4()),
                kind=JobKind.SCAN,
                created_at=utcnow(),
                query_tlp=query_tlp,
                targets=[target],
                subscribers=list(subscribers),
                use_cache=use_cache,
                origin=origin,
            )
        )

    def _start(self, job: Job) -> Job:
        self.schedule(job)
        return job

    def schedule(self, job: Job) -> None:
        """Run a job that is already planned; tests use it to drive one directly."""
        task = asyncio.create_task(self._run(job), name=f"task-{job.id}")
        self._running.add(task)
        task.add_done_callback(self._running.discard)

    async def drain(self) -> None:
        """Wait for every scheduled task. Used by tests, and by shutdown after `cancel`."""
        if self._running:
            await asyncio.gather(*self._running, return_exceptions=True)

    def cancel(self) -> None:
        """Stop the running tasks; their rows stay in whatever state they reached."""
        for task in list(self._running):
            task.cancel()

    # --- running one

    async def _run(self, job: Job) -> None:
        await self.store.save(job)
        await self._publish_event(job.id, "queued", _frame(job))
        job = job.model_copy(update={"state": JobState.RUNNING, "started_at": utcnow()})
        await self.store.save(job)
        await self._publish_event(job.id, "started", _frame(job))
        semaphore = asyncio.Semaphore(JOB_CONCURRENCY)

        async def run_one(index: int) -> None:
            target = job.targets[index]
            if target.state is TargetState.UNSUPPORTED or target.lookup is None:
                await self._settle(job, target, TargetState.UNSUPPORTED, error=target.error)
                return
            running = target.model_copy(update={"state": TargetState.RUNNING})
            job.targets[index] = running
            await self.store.save(job)
            await self._publish_event(
                job.id,
                "target_started",
                {
                    "target_id": running.id,
                    "lookup": running.lookup,
                    "ioc_type": running.ioc_type,
                    "value": running.value,
                },
            )
            request = Request(
                lookup=running.lookup,
                kind=job.request_kind,
                query_tlp=job.query_tlp,
                use_cache=job.use_cache,
            )
            async with semaphore:
                try:
                    result = await self.engine.run(request, running.value)
                except (LookupRefusedError, IoCError) as exc:
                    message = exc.message.format(**exc.params)
                    await self._settle(job, running, TargetState.FAILED, error=message)
                    return
            await self._settle(job, running, TargetState.FINISHED, result_id=result.id)

        # Hash targets run in series: looking up one hash of a file reveals its sibling
        # hashes, and the engine then answers those from the same result (a cache hit)
        # instead of spending new provider API calls on them.
        hash_values = {t.value for t in HASH_TYPES}
        hash_indexes = [
            index
            for index, target in enumerate(job.targets)
            if target.lookup is not None and target.ioc_type in hash_values
        ]
        other_indexes = [
            index for index in range(len(job.targets)) if index not in set(hash_indexes)
        ]

        try:
            for index in hash_indexes:
                await run_one(index)
            if other_indexes:
                await asyncio.gather(*(run_one(index) for index in other_indexes))
        except Exception:
            log.exception("task failed", extra={"task_id": job.id})
            job = job.model_copy(
                update={
                    "state": JobState.FAILED,
                    "finished_at": utcnow(),
                    "error": "internal error",
                }
            )
            await self.store.save(job)
            await self._publish_event(job.id, "failed", {"error": "internal error"})
            JOB_RUNS.labels(state=job.state.value).inc()
            await self._notify(job)
            return
        job = job.model_copy(update={"state": JobState.FINISHED, "finished_at": utcnow()})
        await self.store.save(job)
        await self._publish_event(job.id, "finished", {"counts": job.counts})
        JOB_RUNS.labels(state=job.state.value).inc()
        log.notice(
            "task finished",
            extra={
                "task_id": job.id,
                "kind": job.kind.value,
                "targets": len(job.targets),
                "skipped": job.skipped,
            },
        )
        await self._notify(job)

    async def _settle(
        self,
        job: Job,
        target: Target,
        state: TargetState,
        *,
        result_id: str | None = None,
        error: str | None = None,
    ) -> None:
        settled = target.model_copy(update={"state": state, "result_id": result_id, "error": error})
        for position, existing in enumerate(job.targets):
            if existing.id == settled.id:
                job.targets[position] = settled
                break
        await self.store.save(job)
        await self._publish_event(
            job.id,
            "target_finished",
            {
                "target_id": settled.id,
                "lookup": settled.lookup,
                "ioc_type": settled.ioc_type,
                "value": settled.value,
                "state": state.value,
                "result_id": result_id,
                "error": error,
            },
        )

    async def _notify(self, job: Job) -> None:
        """Publish the finished task to its subscribers (ADR-0010)."""
        if not job.subscribers:
            return
        failed = await self.publisher.publish(job.model_dump(mode="json"), job.subscribers)
        if failed:
            log.warning("task publication incomplete", extra={"task_id": job.id, "failed": failed})

    async def _publish_event(self, task_id: str, kind: EventKind, payload: dict[str, Any]) -> None:
        await self.store.append(task_id, kind, payload)
        self._wakeups.setdefault(task_id, asyncio.Event()).set()

    # --- reading one

    async def events(self, task_id: str, after: int = 0, wait: float = 0.0) -> list[TaskEvent]:
        """Events after `after`, waiting up to `wait` seconds for one to arrive.

        This is the long-poll a subscriber uses today; a WebSocket stream can be built on the
        same event log later (TODO.md).
        """
        deadline = time.monotonic() + max(0.0, wait)
        while True:
            events = await self.store.events(task_id, after)
            if events or time.monotonic() >= deadline:
                return events
            wakeup = self._wakeups.setdefault(task_id, asyncio.Event())
            wakeup.clear()
            remaining = max(0.0, deadline - time.monotonic())
            try:
                await asyncio.wait_for(wakeup.wait(), timeout=remaining or 0.01)
            except TimeoutError:
                return await self.store.events(task_id, after)


def _frame(job: Job) -> dict[str, Any]:
    """The task frame every opening event carries."""
    return {"kind": job.kind.value, "targets": len(job.targets)}
