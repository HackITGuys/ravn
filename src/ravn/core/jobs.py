"""Asynchronous tasks: one request, many lookups, one event log, one signed callback
(ADR-0010, ADR-0011, ADR-0022).

A task is not a lookup. `POST /v1/tasks` hands Ravn a block of text, and Ravn maps every
indicator in it to the lookup function that answers it. The caller gets a UUIDv4 back while
the work runs. Progress is readable while it runs (`GET /v1/tasks/{id}`); the tasks themselves
stay in SQLite, and every step is appended to the event log (`GET /v1/tasks/{id}/events`) —
in Redis when `RAVN_REDIS_URL` is set, else in the SQLite `task_events` table (ADR-0015).

When the request registered a `callback_url`, the answer is fire-and-forget: `POST /v1/tasks`
answers `202` straight away, every finished target is POSTed to the URL piece by piece as it
completes, and the whole task document is POSTed once more when the task reaches a final state —
each delivery signed with the call's shared secret (ADR-0022, ADR-0025, `ravn.core.callbacks`).
"""

from __future__ import annotations

import asyncio
import time
import uuid
from collections.abc import Iterable
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, computed_field

from ravn.config import Settings
from ravn.core.callbacks import CallbackDelivery, hash_secret
from ravn.core.db import Database
from ravn.core.engine import Engine, LookupRefusedError
from ravn.core.events import EventKind, EventLog, EventStore, SqliteEventLog, TaskEvent
from ravn.core.ioc import IoCError, extract_iocs
from ravn.core.lookups import LookupSet
from ravn.core.models import LookupResult, Request
from ravn.core.output import ResultSummary
from ravn.logging import get_logger
from ravn.metrics import JOB_RUNS
from ravn.util import utcnow

log = get_logger(__name__)

JOB_CONCURRENCY = 3
"""Lookups of different functions one task runs at a time. Same-function lookups serialize on
the engine's per-function lock (ADR-0025); Ravn implements no rate limiting."""


class JobKind(StrEnum):
    BULK = "bulk"
    """Many indicators from a block of text, each answered by a lookup function."""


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
    text: str = ""
    """The text of a bulk task, echoed back for traceability."""

    targets: list[Target] = []
    skipped: int = 0
    """Indicators dropped because of RAVN_TASK_MAX_IOCS."""

    callback_url: str | None = None
    """Where the finished task is POSTed, signed with the call's shared secret (ADR-0022)."""

    callback_secret_hash: str | None = None
    """SHA-256 of the callback shared secret; the secret itself is never stored."""

    error: str | None = None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def counts(self) -> dict[str, int]:
        """How many targets are in each state, for a caller following the task."""
        counts: dict[str, int] = {state.value: 0 for state in TargetState}
        for target in self.targets:
            counts[target.state.value] += 1
        return counts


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
        """Drop expired tasks from SQLite and their event logs from the active backend."""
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
        callbacks: CallbackDelivery,
    ) -> None:
        self.settings = settings
        self.functions = functions
        self.engine = engine
        self.store = store
        self.callbacks = callbacks
        self._wakeups: dict[str, asyncio.Event] = {}
        self._running: set[asyncio.Task[None]] = set()
        self._deliveries: set[asyncio.Task[bool]] = set()

    # --- creating one

    def create_task(self, text: str, callback_url: str | None = None) -> tuple[Job, str | None]:
        """Plan a bulk task and start it. Returns the job and, when a callback URL was
        registered, its shared secret — returned once, never stored in plaintext (FR-ENG-07,
        ADR-0022)."""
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
        job = Job(
            id=str(uuid.uuid4()),
            created_at=utcnow(),
            text=text,
            targets=targets,
            skipped=skipped,
        )
        secret: str | None = None
        if callback_url is not None:
            secret = self.callbacks.register(callback_url, job.id)
            job = job.model_copy(
                update={
                    "callback_url": callback_url,
                    "callback_secret_hash": hash_secret(secret),
                }
            )
        return self._start(job), secret

    def _start(self, job: Job) -> Job:
        self.schedule(job)
        return job

    def schedule(self, job: Job) -> None:
        """Run a job that is already planned; tests use it to drive one directly."""
        task = asyncio.create_task(self._run(job), name=f"task-{job.id}")
        self._running.add(task)
        task.add_done_callback(self._running.discard)

    async def drain(self) -> None:
        """Wait for every scheduled task and callback delivery. Used by tests, and by
        shutdown after `cancel`."""
        pending = self._running | self._deliveries
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)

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
            request = Request(lookup=running.lookup)
            async with semaphore:
                try:
                    result = await self.engine.run(request, running.value)
                except (LookupRefusedError, IoCError) as exc:
                    message = exc.message.format(**exc.params)
                    await self._settle(job, running, TargetState.FAILED, error=message)
                    return
            await self._settle(job, running, TargetState.FINISHED, result=result)

        try:
            await asyncio.gather(*(run_one(index) for index in range(len(job.targets))))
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
        result: LookupResult | None = None,
        error: str | None = None,
    ) -> None:
        result_id = result.id if result is not None else None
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
        # Fire-and-forget, piece by piece: each settled target is POSTed to the callback URL as
        # it completes; the whole task document follows in _notify (ADR-0025).
        if job.callback_url is not None and job.callback_secret_hash is not None:
            piece = {
                "task_id": job.id,
                "target": settled.model_dump(mode="json"),
                "result": None
                if result is None
                else ResultSummary(
                    id=result.id,
                    ioc=result.ioc,
                    verdict=result.verdict,
                    started_at=result.started_at,
                    finished_at=result.finished_at,
                ).model_dump(mode="json"),
                # the enriched answer (per-provider entries, never any API key — ADR-0028)
                "entries": []
                if result is None
                else [e.model_dump(mode="json") for e in result.entries],
            }
            self._deliver_piece(job, piece)

    def _deliver_piece(self, job: Job, payload: dict[str, Any]) -> None:
        """Schedule one signed piece-by-piece callback delivery in the background."""
        if job.callback_url is None:
            return
        secret = self.callbacks.secret_for(job.callback_url, job.id)
        if secret is None:
            return
        task = asyncio.create_task(
            self.callbacks.deliver(job.callback_url, secret, payload), name="callback-piece"
        )
        self._deliveries.add(task)
        task.add_done_callback(self._deliveries.discard)

    async def _notify(self, job: Job) -> None:
        """Deliver the finished task to its callback URL, signed (ADR-0022)."""
        if job.callback_url is None or job.callback_secret_hash is None:
            return
        # The plaintext secret exists only at registration; delivery re-derives it from the
        # master secret and the stored URL + task id.
        secret = self.callbacks.secret_for(job.callback_url, job.id)
        if secret is None:
            return
        ok = await self.callbacks.deliver(job.callback_url, secret, job.model_dump(mode="json"))
        if not ok:
            log.warning(
                "callback delivery failed; the task itself is unaffected", extra={"task_id": job.id}
            )

    async def _publish_event(self, task_id: str, kind: EventKind, payload: dict[str, Any]) -> None:
        await self.store.append(task_id, kind, payload)
        self._wakeups.setdefault(task_id, asyncio.Event()).set()

    # --- reading one

    async def wait_terminal(self, job: Job, poll_wait: float = 30.0) -> Job:
        """Hold until the task reaches a terminal state (ADR-0025 same-session answer); woken
        by each new event instead of busy-polling. Starts from the given job, so the window
        before the runner's first save cannot end the wait early."""
        after = 0
        while job.state.open:
            events = await self.events(job.id, after, poll_wait)
            if events:
                after = events[-1].seq
            fresh = await self.store.get(job.id)
            if fresh is not None:
                job = fresh
        return job

    async def events(self, task_id: str, after: int = 0, wait: float = 0.0) -> list[TaskEvent]:
        """Events after `after`, waiting up to `wait` seconds for one to arrive."""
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
