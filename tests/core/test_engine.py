"""Engine behaviour: FR-ENG-02..06, FR-TLP-02/04/05, FR-ACC-08, FR-IOC-05."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from typing import Any, ClassVar

import httpx
import pytest

from ravn.config import Settings
from ravn.core.db import Database
from ravn.core.engine import Engine, TaskRefusedError, aggregate_verdict, result_tlp
from ravn.core.models import Finding, IoC, IoCType, PlatformContext, Request, Verdict
from ravn.core.stores import ResultStore
from ravn.core.tasks import TaskDef, VerdictConfig
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, fact

IOC = IoC(type=IoCType.IPV4, value="8.8.8.8", original="8.8.8.8")


def fake_provider(
    name: str,
    *,
    verdict: Verdict = Verdict.UNKNOWN,
    tlp: TLP = TLP.CLEAR,
    delay: float = 0.0,
    configured: bool = True,
    discloses: bool = False,
    raises: Exception | None = None,
    types: frozenset[IoCType] = frozenset({IoCType.IPV4, IoCType.DOMAIN}),
    submit: bool = False,
) -> type[BaseProvider]:
    class Fake(BaseProvider):
        ioc_types: ClassVar[frozenset[IoCType]] = types
        default_tlp: ClassVar[TLP] = tlp
        discloses_query: ClassVar[bool] = discloses
        supports_submit: ClassVar[bool] = submit

        def is_configured(self) -> bool:
            return configured

        async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
            await asyncio.sleep(delay)
            if raises is not None:
                raise raises
            return self.finding(ioc, verdict=verdict, facts=[fact("Label", name)])

    Fake.name = name
    Fake.display_name = name.upper()
    return Fake


def task(name: str, providers: list[str | dict[str, Any]], **extra: Any) -> TaskDef:
    refs = [p if isinstance(p, dict) else {"name": p} for p in providers]
    data = {
        "name": name,
        "kind": "lookup",
        "description": "test task",
        "accepts": ["ipv4"],
        "providers": refs,
        **extra,
    }
    return TaskDef.model_validate(data)


@pytest.fixture
def make_engine(settings_factory: Callable[..., Settings], db: Database) -> Callable[..., Engine]:
    def make(tasks: list[TaskDef], providers: list[type[BaseProvider]], **settings: Any) -> Engine:
        config = settings_factory(**settings)
        client = httpx.AsyncClient()
        instances = {cls.name: cls(config, client) for cls in providers}
        return Engine(
            config,
            {t.name: t for t in tasks},
            instances,
            ResultStore(db, config.result_retention),
        )

    return make


def request(task_name: str, tlp: TLP = TLP.GREEN, user: str = "u1") -> Request:
    return Request(
        platform="cli",
        context=PlatformContext(channel_id="c1"),
        user_id=user,
        task=task_name,
        query_tlp=tlp,
    )


async def test_partial_results_keep_task_order(make_engine: Callable[..., Engine]) -> None:
    """FR-ENG-02/03: one failing, slow or unconfigured source never fails the task."""
    providers = [
        fake_provider("ok", verdict=Verdict.MALICIOUS),
        fake_provider("unconfigured", configured=False),
        fake_provider("hidden", configured=False),
        fake_provider("broken", raises=RuntimeError("boom")),
        fake_provider("slow", delay=5),
    ]
    engine = make_engine(
        [
            task(
                "ip",
                [
                    "ok",
                    "unconfigured",
                    {"name": "hidden", "optional": True},
                    "broken",
                    "slow",
                    "missing",
                ],
            )
        ],
        providers,
        task_timeout_seconds=0.3,
    )
    result = await engine.run(request("ip"), "8.8.8.8")

    assert [(f.provider, f.status) for f in result.findings] == [
        ("ok", "ok"),
        ("unconfigured", "skipped"),
        ("broken", "error"),
        ("slow", "timeout"),
        ("missing", "skipped"),
    ]
    assert result.verdict is Verdict.MALICIOUS


async def test_provider_timeout(make_engine: Callable[..., Engine]) -> None:
    engine = make_engine(
        [task("ip", ["slow"])], [fake_provider("slow", delay=1)], provider_timeout_seconds=0.05
    )
    result = await engine.run(request("ip"), "8.8.8.8")
    assert result.findings[0].status == "timeout"


def _finding(provider: str, verdict: Verdict, tlp: TLP = TLP.CLEAR, status: str = "ok") -> Finding:
    return Finding.model_validate(
        {
            "provider": provider,
            "provider_name": provider,
            "ioc": IOC,
            "status": status,
            "verdict": verdict,
            "tlp": tlp,
            "fetched_at": "2026-01-01T00:00:00Z",
        }
    )


def test_worst_verdict_wins() -> None:
    findings = [
        _finding("a", Verdict.HARMLESS),
        _finding("b", Verdict.SUSPICIOUS),
        _finding("c", Verdict.MALICIOUS, status="error"),
    ]
    assert aggregate_verdict(findings, VerdictConfig()) is Verdict.SUSPICIOUS
    assert aggregate_verdict([], VerdictConfig()) is Verdict.UNKNOWN


def test_weighted_verdict() -> None:
    findings = [
        _finding("a", Verdict.MALICIOUS),
        _finding("b", Verdict.HARMLESS),
        _finding("c", Verdict.UNKNOWN),
    ]
    heavy_a = VerdictConfig(strategy="weighted", weights={"a": 3, "b": 1})
    heavy_b = VerdictConfig(strategy="weighted", weights={"a": 1, "b": 5})
    assert aggregate_verdict(findings, heavy_a) is Verdict.MALICIOUS
    assert aggregate_verdict(findings, heavy_b) is Verdict.HARMLESS


@pytest.mark.parametrize("label", list(TLP))
async def test_every_finding_is_shown_whatever_its_tlp(
    make_engine: Callable[..., Engine], label: TLP
) -> None:
    """ADR-0006 / FR-ACC-08: no ceiling. A TLP:RED finding is shown and labels the result."""
    engine = make_engine(
        [task("ip", ["public", "labelled"])],
        [
            fake_provider("public", verdict=Verdict.HARMLESS),
            fake_provider("labelled", verdict=Verdict.MALICIOUS, tlp=label),
        ],
    )
    result = await engine.run(request("ip"), "8.8.8.8")
    assert [(f.provider, f.tlp) for f in result.findings] == [
        ("public", TLP.CLEAR),
        ("labelled", label),
    ]
    assert result.verdict is Verdict.MALICIOUS
    assert result.tlp is label


def test_result_tlp_is_the_most_restrictive_with_data() -> None:
    """FR-TLP-05: empty rows do not count; otherwise the most restrictive label wins."""
    rows = [
        _finding("a", Verdict.UNKNOWN, TLP.CLEAR),
        _finding("b", Verdict.UNKNOWN, TLP.AMBER),
        _finding("c", Verdict.UNKNOWN, TLP.RED, status="not_found"),
        _finding("d", Verdict.UNKNOWN, TLP.RED, status="error"),
    ]
    assert result_tlp(rows) is TLP.AMBER
    assert result_tlp(rows[2:]) is TLP.CLEAR
    assert result_tlp([]) is TLP.CLEAR


async def test_result_tlp_counts_only_findings_with_data(
    make_engine: Callable[..., Engine],
) -> None:
    """FR-TLP-05: an empty "no data" row does not raise the label of the whole result."""
    engine = make_engine(
        [task("ip", ["clear", "green-empty"])],
        [fake_provider("clear"), fake_provider("green-empty", configured=False, tlp=TLP.GREEN)],
    )
    result = await engine.run(request("ip"), "8.8.8.8")
    assert result.tlp is TLP.CLEAR


def test_query_tlp_defaults_to_the_setting(make_engine: Callable[..., Engine]) -> None:
    """FR-TLP-04: no option → RAVN_DEFAULT_QUERY_TLP; an invalid label is an error."""
    engine = make_engine([], [], default_query_tlp="amber")
    assert engine.query_tlp(None) is TLP.AMBER
    assert engine.query_tlp("clear") is TLP.CLEAR
    with pytest.raises(ValueError):
        engine.query_tlp("purple")


async def test_submit_tasks_refuse_amber_queries(make_engine: Callable[..., Engine]) -> None:
    """FR-TLP-04: an AMBER question never reaches a submit task."""
    submit = task("scan", ["scanner"], kind="submit")
    engine = make_engine([submit], [fake_provider("scanner", submit=True)])
    with pytest.raises(TaskRefusedError) as info:
        engine.prepare(request("scan", tlp=TLP.AMBER), "8.8.8.8")
    assert info.value.reason == "opsec"
    assert engine.prepare(request("scan", tlp=TLP.GREEN), "8.8.8.8").task.name == "scan"


async def test_disclosing_sources_are_skipped_for_amber_queries(
    make_engine: Callable[..., Engine],
) -> None:
    engine = make_engine(
        [task("ip", ["quiet", "loud"])],
        [fake_provider("quiet"), fake_provider("loud", discloses=True)],
    )
    amber = await engine.run(request("ip", tlp=TLP.AMBER), "8.8.8.8")
    assert [(f.provider, f.status) for f in amber.findings] == [
        ("quiet", "ok"),
        ("loud", "skipped"),
    ]
    green = await engine.run(request("ip", tlp=TLP.GREEN), "8.8.8.8")
    assert [f.status for f in green.findings] == ["ok", "ok"]


async def test_unknown_tasks_are_refused(make_engine: Callable[..., Engine]) -> None:
    engine = make_engine([task("ip", ["p"])], [fake_provider("p")])
    with pytest.raises(TaskRefusedError) as info:
        engine.prepare(request("nope"), "8.8.8.8")
    assert info.value.reason == "unknown"
    assert engine.known("ip") and engine.known("help") and not engine.known("nope")


async def test_extract_runs_matching_tasks(make_engine: Callable[..., Engine]) -> None:
    ip_task = task("ip", ["p"])
    domain_task = task("domain", ["p"], accepts=["domain"])
    engine = make_engine([ip_task, domain_task], [fake_provider("p")], extract_max_iocs=2)
    extract = await engine.extract(
        request("extract"), "8.8.8.8 and evil[.]example and a@evil.example and 1.1.1.1"
    )
    assert [(r.task, r.ioc.value) for r in extract.results] == [
        ("ip", "8.8.8.8"),
        ("domain", "evil.example"),
    ]
    assert extract.skipped == 2


async def test_any_user_can_fetch_a_result(make_engine: Callable[..., Engine]) -> None:
    """FR-ACC-08: results are not scoped; `latest` is the user's own latest in the channel."""
    engine = make_engine([task("ip", ["p"])], [fake_provider("p")])
    result = await engine.run(request("ip", user="u1"), "8.8.8.8")
    assert await engine.results.get(result.id) is not None
    latest = await engine.results.latest(platform="cli", channel_id="c1", user_id="u1")
    assert latest is not None and latest.id == result.id
    assert await engine.results.latest(platform="cli", channel_id="c1", user_id="u2") is None
