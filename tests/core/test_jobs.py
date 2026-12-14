"""Asynchronous tasks and their publication: FR-ENG-07, FR-IOC-05, ADR-0010, ADR-0011."""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable, Mapping
from datetime import timedelta
from pathlib import Path
from typing import Any, ClassVar

import httpx
import pytest
import respx

from conftest import FakeRedis
from ravn.config import Settings
from ravn.core.db import Database
from ravn.core.engine import Engine
from ravn.core.events import EventLog
from ravn.core.ioc import parse_ioc
from ravn.core.jobs import Job, JobKind, JobState, TargetState, TaskRunner, TaskStore
from ravn.core.lookups import LookupDef, LookupSet
from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.core.stores import ResultStore
from ravn.core.subscribers import (
    Publisher,
    SubscriberDef,
    SubscriberFileError,
    load_subscribers,
    validate_subscribers,
)
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, fact


class _Stub(BaseProvider):
    """A source that knows the indicator."""

    name: ClassVar[str] = "stub"
    display_name: ClassVar[str] = "Stub"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset(
        {IoCType.IPV4, IoCType.DOMAIN, IoCType.SHA256, IoCType.URL}
    )

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        return self.finding(ioc, verdict=Verdict.SUSPICIOUS, facts=[fact("Seen by", "stub")])


class _Empty(_Stub):
    """A source that has never seen the indicator, so a scan has nothing to report."""

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        return self.not_found(ioc)


class _Scanner(_Stub):
    """A source that can be asked for a new scan."""

    name: ClassVar[str] = "scanstub"
    display_name: ClassVar[str] = "Scanner"
    supports_submit: ClassVar[bool] = True

    async def submit(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        return self.finding(
            ioc,
            verdict=Verdict.SUSPICIOUS,
            facts=[fact("Scan ID", "0f8c0000-0000-4000-8000-000000000000")],
        )


def _functions() -> LookupSet:
    def one(name: str, accepts: str) -> LookupDef:
        return LookupDef.model_validate(
            {
                "name": name,
                "description": name,
                "accepts": [accepts],
                "providers": [{"name": "stub"}],
            }
        )

    scan = LookupDef.model_validate(
        {
            "name": "url",
            "kind": "scan",
            "description": "scan",
            "accepts": ["url"],
            "submit": [{"name": "scanstub"}],
        }
    )
    return LookupSet(
        lookups={
            "ip": one("ip", "ipv4"),
            "domain": one("domain", "domain"),
            "url": one("url", "url"),
        },
        scans={"url": scan},
    )


@pytest.fixture
def runner(
    settings_factory: Callable[..., Settings],
    db: Database,
    http_client: httpx.AsyncClient,
    fake_redis: FakeRedis,
) -> Callable[..., TaskRunner]:
    def make(subscribers: Mapping[str, SubscriberDef] | None = None, **settings: Any) -> TaskRunner:
        config = settings_factory(**settings)
        functions = _functions()
        providers = {
            "stub": _Stub(config, http_client),
            "scanstub": _Scanner(config, http_client),
        }
        results = ResultStore(db, config.result_retention)
        engine = Engine(config, functions, providers, results)
        store = TaskStore(
            db,
            EventLog(fake_redis, prefix="ravn"),
            config.result_retention,
            config.result_retention,
        )
        publisher = Publisher(
            subscribers or {"audit": SubscriberDef(name="audit", kind="log")},
            http_client,
        )
        return TaskRunner(config, functions, engine, store, publisher)

    return make


# --- bulk tasks ----------------------------------------------------------------------------


async def test_a_task_plans_one_target_per_indicator(runner: Callable[..., TaskRunner]) -> None:
    """FR-IOC-05: duplicates collapse, the cap counts the rest, unknown types are unsupported."""
    tasks = runner(task_max_iocs=3)
    job = tasks.create_task(
        "8.8.8.8, evil[.]example, 8.8.8.8, a@evil.example, 1.1.1.1, https://example.com/x",
        TLP.GREEN,
    )
    assert isinstance(job, Job)
    assert job.kind is JobKind.BULK
    assert job.state is JobState.QUEUED
    assert [(t.value, t.lookup, t.state) for t in job.targets] == [
        ("8.8.8.8", "ip", TargetState.PENDING),
        ("evil.example", "domain", TargetState.PENDING),
        ("a@evil.example", None, TargetState.UNSUPPORTED),
    ]
    assert job.skipped == 2
    # Every task and every target is identified by its own UUIDv4, and no two are equal.
    ids = [job.id, *(target.id for target in job.targets)]
    assert all(uuid.UUID(value).version == 4 for value in ids)
    assert len(set(ids)) == len(ids)
    await tasks.drain()


async def test_a_task_runs_every_lookup_and_publishes_its_events(
    runner: Callable[..., TaskRunner],
    fake_redis: FakeRedis,
) -> None:
    tasks = runner()
    job = tasks.create_task("8.8.8.8, evil[.]example", TLP.GREEN, ["audit"])
    await tasks.drain()

    finished = await tasks.store.get(job.id)
    assert finished is not None and finished.state is JobState.FINISHED
    assert finished.started_at is not None and finished.finished_at is not None
    assert [t.state for t in finished.targets] == [TargetState.FINISHED, TargetState.FINISHED]
    assert all(target.result_id for target in finished.targets)
    assert finished.counts["finished"] == 2

    # Every target's result is stored and exportable by its own id.
    for target in finished.targets:
        stored = await tasks.engine.results.get(target.result_id or "")
        assert stored is not None and stored.lookup in {"ip", "domain"}

    # Targets run concurrently, so their events interleave; the frame does not.
    events = await tasks.events(job.id)
    kinds = [event.kind for event in events]
    assert kinds[0] == "queued" and kinds[1] == "started" and kinds[-1] == "finished"
    assert kinds.count("target_started") == 2 and kinds.count("target_finished") == 2
    assert all(kind.startswith("target_") for kind in kinds[2:-1])
    assert [event.seq for event in events] == list(range(1, len(events) + 1))
    assert events[0].payload == {"kind": "bulk", "targets": 2}
    # An event names its target by UUIDv4; there is no numeric index to decode.
    target_ids = {target.id for target in finished.targets}
    for event in events:
        if event.kind.startswith("target_"):
            assert event.payload["target_id"] in target_ids
            assert "index" not in event.payload

    # ADR-0015: the log is a Redis list under one key per task, with a TTL refreshed on
    # every append — seq is the list position.
    log_key = EventLog(fake_redis, prefix="ravn").key(job.id)
    assert len(fake_redis.lists[log_key]) == len(events)
    assert fake_redis.expires[log_key] > time.time()


async def test_events_can_be_read_incrementally(runner: Callable[..., TaskRunner]) -> None:
    """A subscriber keeps a cursor: `after` never repeats an event it has already seen."""
    tasks = runner()
    job = tasks.create_task("8.8.8.8", TLP.GREEN)
    await tasks.drain()
    first = await tasks.events(job.id, after=0, wait=0)
    tail = await tasks.events(job.id, after=2, wait=0)
    assert [event.seq for event in first][:2] == [1, 2]
    assert [event.seq for event in tail] == [3, 4, 5]
    assert await tasks.events(job.id, after=99, wait=0) == []


MD5_A = "a" * 32
SHA256_B = "b" * 64


class _HashFeed(_Stub):
    """A source whose hash answer carries the file's other hashes."""

    name: ClassVar[str] = "hashfeed"
    display_name: ClassVar[str] = "HashFeed"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.MD5, IoCType.SHA256})

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.calls: list[str] = []

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        self.calls.append(ioc.value)
        return self.finding(
            ioc,
            verdict=Verdict.MALICIOUS,
            facts=[fact("Seen by", "hashfeed")],
            raw={"md5": MD5_A, "sha256": SHA256_B},
        )


async def test_hash_targets_run_in_series_and_dedupe(
    settings_factory: Callable[..., Settings],
    db: Database,
    http_client: httpx.AsyncClient,
    fake_redis: FakeRedis,
) -> None:
    """A bulk task holding an MD5 and its SHA256 asks the source once, not twice."""
    config = settings_factory()
    functions = LookupSet(
        lookups={
            "hash": LookupDef.model_validate(
                {
                    "name": "hash",
                    "description": "hash",
                    "accepts": ["md5", "sha256"],
                    "providers": [{"name": "hashfeed"}],
                }
            )
        },
        scans={},
    )
    feed = _HashFeed(config, http_client)
    engine = Engine(config, functions, {"hashfeed": feed}, ResultStore(db, config.result_retention))
    store = TaskStore(
        db, EventLog(fake_redis, prefix="ravn"), config.result_retention, config.result_retention
    )
    publisher = Publisher({"audit": SubscriberDef(name="audit", kind="log")}, http_client)
    runner = TaskRunner(config, functions, engine, store, publisher)

    job = runner.create_task(f"{MD5_A}, {SHA256_B}", TLP.GREEN)
    assert [t.lookup for t in job.targets] == ["hash", "hash"]
    await runner.drain()

    finished = await store.get(job.id)
    assert finished is not None and finished.state is JobState.FINISHED
    assert [t.state for t in finished.targets] == [TargetState.FINISHED, TargetState.FINISHED]
    assert feed.calls == [MD5_A]  # the SHA256 target was served from the MD5 lookup
    results = [await engine.results.get(t.result_id or "") for t in finished.targets]
    assert all(r is not None for r in results)
    sha_result = next(r for r in results if r is not None and r.ioc.value == SHA256_B)
    assert all(f.cached for f in sha_result.findings)


async def test_an_unsupported_indicator_is_reported_not_run(
    runner: Callable[..., TaskRunner],
) -> None:
    tasks = runner()
    job = tasks.create_task("a@evil.example", TLP.GREEN)
    await tasks.drain()
    finished = await tasks.store.get(job.id)
    assert finished is not None
    assert finished.targets[0].state is TargetState.UNSUPPORTED
    assert finished.targets[0].error == "no lookup function accepts email values"
    assert finished.state is JobState.FINISHED


async def test_running_tasks_are_listed_and_expired_ones_purged(
    runner: Callable[..., TaskRunner], db: Database, fake_redis: FakeRedis
) -> None:
    tasks = runner(result_retention=timedelta(seconds=-1))
    job = tasks.create_task("8.8.8.8", TLP.GREEN)
    await tasks.drain()
    assert [item.id for item in await tasks.store.recent([JobState.FINISHED])] == [job.id]
    assert await tasks.store.recent([JobState.RUNNING]) == []
    # The event log lives in Redis: one list per task.
    log_key = EventLog(fake_redis, prefix="ravn").key(job.id)
    assert log_key in fake_redis.lists
    await tasks.store.purge()
    assert await tasks.store.get(job.id) is None
    assert await tasks.events(job.id) == []
    assert log_key not in fake_redis.lists  # the purged task's log is dropped with it


async def test_without_redis_the_event_log_falls_back_to_sqlite(
    settings_factory: Callable[..., Settings], db: Database
) -> None:
    """ADR-0015: no RAVN_REDIS_URL means the event log uses the SQLite fallback: same
    seq/cursor semantics, persisted in the `task_events` table."""
    store = TaskStore(db, None, timedelta(hours=24), timedelta(hours=24))
    first = await store.append("task-1", "queued", {"kind": "bulk"})
    second = await store.append("task-1", "started", {"kind": "bulk"})
    assert (first.seq, second.seq) == (1, 2)

    events = await store.events("task-1")
    assert [(e.seq, e.kind) for e in events] == [(1, "queued"), (2, "started")]
    assert [e.seq for e in await store.events("task-1", after=1)] == [2]
    rows = await db.fetchall("SELECT seq, kind FROM task_events WHERE task_id = 'task-1'")
    assert [(row["seq"], row["kind"]) for row in rows] == [(1, "queued"), (2, "started")]

    # Purging a task drops its SQLite event rows with it.
    await db.execute(
        "INSERT INTO tasks (id, created_at, updated_at, state, payload) VALUES (?, ?, ?, ?, ?)",
        ("task-1", 0.0, 0.0, "finished", "{}"),
    )
    await store.purge()
    assert await store.events("task-1") == []
    remaining = await db.fetchone("SELECT COUNT(*) AS n FROM task_events WHERE task_id = 'task-1'")
    assert remaining is not None and remaining["n"] == 0


# --- scans as tasks (ADR-0011) --------------------------------------------------------------


async def test_a_scan_is_a_task_that_looks_up_then_submits(
    runner: Callable[..., TaskRunner], http_client: httpx.AsyncClient
) -> None:
    """A scan finishes on submission: the vendor's own scan id is in the finding."""
    tasks = runner()
    tasks.engine.providers["stub"] = _Empty(tasks.settings, http_client)
    definition = tasks.functions.scans["url"]
    job = tasks.create_scan(definition, parse_ioc("https://example.com/x"), TLP.GREEN)

    assert job.kind is JobKind.SCAN
    assert uuid.UUID(job.id).version == 4
    assert len(job.targets) == 1
    assert job.targets[0].lookup == "url"
    assert uuid.UUID(job.targets[0].id).version == 4
    assert job.text == ""

    await tasks.drain()
    finished = await tasks.store.get(job.id)
    assert finished is not None and finished.state is JobState.FINISHED
    target = finished.targets[0]
    assert target.state is TargetState.FINISHED
    assert target.result_id

    result = await tasks.engine.results.get(target.result_id or "")
    assert result is not None
    assert result.request.kind == "scan"
    assert [(f.provider, f.status) for f in result.findings] == [
        ("stub", "not_found"),
        ("scanstub", "ok"),
    ]

    events = await tasks.events(job.id)
    assert events[0].payload == {"kind": "scan", "targets": 1}
    assert events[-1].kind == "finished"


async def test_a_scan_of_a_known_url_submits_nothing(runner: Callable[..., TaskRunner]) -> None:
    """The lookup pass answers, so no scan source is asked and no scan is spent."""
    tasks = runner()
    job = tasks.create_scan(
        tasks.functions.scans["url"], parse_ioc("https://example.com/x"), TLP.GREEN
    )
    await tasks.drain()
    finished = await tasks.store.get(job.id)
    assert finished is not None
    result = await tasks.engine.results.get(finished.targets[0].result_id or "")
    assert result is not None
    assert [f.provider for f in result.findings] == ["stub"]


# --- subscribers ---------------------------------------------------------------------------


def test_subscribers_are_loaded_and_validated(tmp_path: Path) -> None:
    path = tmp_path / "subscribers.yaml"
    path.write_text(
        "subscribers:\n"
        "  - {name: audit, kind: log}\n"
        "  - {name: siem, kind: spool, path: /tmp/siem.jsonl}\n"
        "  - {name: partner, kind: webhook, url: 'https://example.com/hook'}\n",
        encoding="utf-8",
    )
    subscribers = load_subscribers(path)
    assert set(subscribers) == {"audit", "siem", "partner"}
    assert validate_subscribers(subscribers) == []
    assert load_subscribers(tmp_path / "missing.yaml") == {}


@pytest.mark.parametrize(
    "content",
    [
        "subscribers:\n  - {name: p, kind: webhook}\n",
        "subscribers:\n  - {name: p, kind: webhook, url: 'http://example.com'}\n",
        "subscribers:\n  - {name: s, kind: spool}\n",
        "subscribers:\n  - {name: a, kind: log, url: 'https://example.com'}\n",
        "subscribers:\n  - {name: dup, kind: log}\n  - {name: dup, kind: log}\n",
        "subscribers:\n  - {name: p, kind: pigeon}\n",
        "not: a subscriber file\n",
    ],
)
def test_invalid_subscriber_files(tmp_path: Path, content: str) -> None:
    path = tmp_path / "subscribers.yaml"
    path.write_text(content, encoding="utf-8")
    try:
        problems = validate_subscribers(load_subscribers(path))
    except SubscriberFileError:
        return  # rejected while parsing, which is also a rejection
    assert problems


async def test_a_spool_subscriber_gets_one_json_line_per_task(
    tmp_path: Path, http_client: httpx.AsyncClient
) -> None:
    spool = tmp_path / "spool" / "siem.jsonl"
    publisher = Publisher(
        {"siem": SubscriberDef(name="siem", kind="spool", path=spool)}, http_client
    )
    assert publisher.unknown(["siem", "nope"]) == ["nope"]
    assert await publisher.publish({"id": "abc", "state": "finished"}, ["siem"]) == []
    assert '"id": "abc"' in spool.read_text(encoding="utf-8")


@respx.mock
async def test_a_webhook_subscriber_is_called_and_a_failure_is_swallowed(
    http_client: httpx.AsyncClient,
) -> None:
    route = respx.post("https://example.com/hook").mock(return_value=httpx.Response(204))
    subscriber = SubscriberDef(name="partner", kind="webhook", url="https://example.com/hook")
    publisher = Publisher({"partner": subscriber}, http_client)
    assert await publisher.publish({"id": "abc"}, ["partner"]) == []
    assert route.called

    respx.post("https://example.com/hook").mock(return_value=httpx.Response(500))
    assert await publisher.publish({"id": "abc"}, ["partner"]) == ["partner"]


async def test_a_failing_subscriber_does_not_fail_the_task(
    runner: Callable[..., TaskRunner], tmp_path: Path
) -> None:
    tasks = runner({"broken": SubscriberDef(name="broken", kind="spool", path=tmp_path)})
    job = tasks.create_task("8.8.8.8", TLP.GREEN, ["broken"])  # a directory, so writing fails
    await tasks.drain()
    finished = await tasks.store.get(job.id)
    assert finished is not None and finished.state is JobState.FINISHED
