"""Asynchronous tasks: one bulk request, many lookups, one published event log (ADR-0010).

A task is not a lookup. `POST /v1/tasks` hands Ravn a block of text, Ravn maps every
indicator in it to the lookup function that answers it, and the caller gets a UUIDv4 back
while the work runs in the background. Progress is readable while it runs
(`GET /v1/tasks/{id}`) and every step is appended to an event log
(`GET /v1/tasks/{id}/events`), which is what a subscriber consumes.
"""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field

from ravn.config import Settings
from ravn.core.db import Database
from ravn.core.engine import Engine, LookupRefusedError
from ravn.core.ioc import IoCError, extract_iocs
from ravn.core.lookups import LookupSet
from ravn.core.models import Request
from ravn.core.subscribers import Publisher
from ravn.intel.tlp import TLP
from ravn.logging import get_logger
from ravn.metrics import JOB_RUNS
from ravn.util import utcnow

log = get_logger(__name__)

JOB_CONCURRENCY = 3
"""Lookups one task runs at a time, so a bulk job stays inside provider rate limits."""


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

    value: str
    ioc_type: str
    lookup: str | None = None
    state: TargetState = TargetState.PENDING
    result_id: str | None = None
    error: str | None = None


class Job(BaseModel):
    id: str
    """UUIDv4: the handle the caller polls and the identifier in every event."""
    state: JobState = JobState.QUEUED
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    query_tlp: TLP = TLP.GREEN
    text: str
    """The text the caller sent. It is their own input, echoed back for traceability."""
    targets: list[Target] = []
    skipped: int = 0
    """Indicators dropped because of RAVN_TASK_MAX_IOCS."""
    subscribers: list[str] = []
    error: str | None = None

    @property
    def counts(self) -> dict[str, int]:
        counts: dict[str, int] = {state.value: 0 for state in TargetState}
        for target in self.targets:
            counts[target.state.value] += 1
        return counts


EventKind = Literal["queued", "started", "target_started", "target_finished", "finished", "failed"]


class TaskEvent(BaseModel):
    seq: int
    at: datetime
    kind: EventKind
    payload: dict[str, Any] = {}


class TaskStore:
    """Tasks and their event log, so both survive a restart."""

    def __init__(self, db: Database, retention: timedelta, event_retention: timedelta) -> None:
        self._db = db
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

    async def list(self, states: Iterable[JobState], limit: int = 100) -> list[Job]:
        wanted = [state.value for state in states]
        if not wanted:
            return []
        placeholders = ",".join("?" * len(wanted))
        rows = await self._db.fetchall(
            f"SELECT payload FROM tasks WHERE state IN ({placeholders})"
            " ORDER BY created_at DESC LIMIT ?",
            (*wanted, limit),
        )
        return [Job.model_validate_json(row["payload"]) for row in rows]

    async def append(self, task_id: str, kind: EventKind, payload: dict[str, Any]) -> TaskEvent:
        def work(conn: Any) -> int:
            row = conn.execute(
                "SELECT COALESCE(MAX(seq), 0) FROM task_events WHERE task_id = ?", (task_id,)
            ).fetchone()
            seq = int(row[0]) + 1
            conn.execute(
                "INSERT INTO task_events (task_id, seq, at, kind, payload) VALUES (?, ?, ?, ?, ?)",
                (task_id, seq, time.time(), kind, json.dumps(payload)),
            )
            return seq

        seq = await self._db.run(work)
        return TaskEvent(seq=seq, at=utcnow(), kind=kind, payload=payload)

    async def events(self, task_id: str, after: int = 0, limit: int = 200) -> list[TaskEvent]:
        rows = await self._db.fetchall(
            "SELECT seq, at, kind, payload FROM task_events WHERE task_id = ? AND seq > ?"
            " ORDER BY seq LIMIT ?",
            (task_id, after, limit),
        )
        return [
            TaskEvent(
                seq=int(row["seq"]),
                at=datetime.fromtimestamp(row["at"], UTC),
                kind=row["kind"],
                payload=json.loads(row["payload"]),
            )
            for row in rows
        ]

    async def purge(self) -> None:
        task_cutoff = time.time() - self._retention.total_seconds()
        event_cutoff = time.time() - self._event_retention.total_seconds()
        await self._db.execute(
            "DELETE FROM task_events WHERE task_id IN"
            " (SELECT id FROM tasks WHERE created_at < ?) OR at < ?",
            (task_cutoff, event_cutoff),
        )
        await self._db.execute("DELETE FROM tasks WHERE created_at < ?", (task_cutoff,))


class TaskRunner:
    """Turns a block of text into a background job and drives it to a final state."""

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

    def submit(self, text: str, query_tlp: TLP, subscribers: Sequence[str] = ()) -> Job:
        """Plan the task and start it. Returns at once; the caller gets the id (FR-ENG-07)."""
        iocs, skipped = extract_iocs(text, self.settings.task_max_iocs)
        targets: list[Target] = []
        for ioc in iocs:
            definition = self.functions.function_for(ioc.type)
            targets.append(
                Target(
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
            query_tlp=query_tlp,
            text=text,
            targets=targets,
            skipped=skipped,
            subscribers=list(subscribers),
            state=JobState.QUEUED,
        )
        self.start(job)
        return job

    def start(self, job: Job) -> None:
        """Persist and schedule a job. Separate from `submit` so tests can drive one directly."""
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
        await self._publish_event(job.id, "queued", {"targets": len(job.targets)})
        job = job.model_copy(update={"state": JobState.RUNNING, "started_at": utcnow()})
        await self.store.save(job)
        await self._publish_event(job.id, "started", {"targets": len(job.targets)})
        semaphore = asyncio.Semaphore(JOB_CONCURRENCY)

        async def run_one(index: int) -> None:
            target = job.targets[index]
            if target.state is TargetState.UNSUPPORTED or target.lookup is None:
                await self._settle(job, index, target, TargetState.UNSUPPORTED)
                return
            running = target.model_copy(update={"state": TargetState.RUNNING})
            job.targets[index] = running
            await self.store.save(job)
            await self._publish_event(
                job.id,
                "target_started",
                {"index": index, "lookup": running.lookup, "value": running.value},
            )
            request = Request(lookup=running.lookup, query_tlp=job.query_tlp)
            async with semaphore:
                try:
                    result = await self.engine.run(request, running.value)
                except (LookupRefusedError, IoCError) as exc:
                    message = exc.message.format(**exc.params)
                    await self._settle(
                        job, index, running, TargetState.FAILED, error=message
                    )
                    return
            await self._settle(job, index, running, TargetState.FINISHED, result_id=result.id)

        try:
            await asyncio.gather(*(run_one(index) for index in range(len(job.targets))))
        except Exception:
            log.exception("task failed", extra={"task_id": job.id})
            job = job.model_copy(
                update={"state": JobState.FAILED, "finished_at": utcnow(), "error": "internal error"}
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
            extra={"task_id": job.id, "targets": len(job.targets), "skipped": job.skipped},
        )
        await self._notify(job)

    async def _settle(
        self,
        job: Job,
        index: int,
        target: Target,
        state: TargetState,
        *,
        result_id: str | None = None,
        error: str | None = None,
    ) -> None:
        settled = target.model_copy(update={"state": state, "result_id": result_id, "error": error})
        job.targets[index] = settled
        await self.store.save(job)
        await self._publish_event(
            job.id,
            "target_finished",
            {
                "index": index,
                "lookup": settled.lookup,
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
