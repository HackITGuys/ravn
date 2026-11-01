"""Engine behaviour: FR-ENG-02..06, FR-TLP-03..05, FR-TLP-07, FR-ACC-05, FR-IOC-05."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping
from typing import Any, ClassVar

import httpx
import pytest

from ravn.config import Settings
from ravn.core.access import AccessPolicy, Team, TeamsConfig
from ravn.core.db import Database
from ravn.core.engine import Engine, TaskRefusedError, aggregate_verdict, apply_tlp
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


TEAMS = TeamsConfig.model_validate(
    {
        "teams": [
            {
                "name": "green",
                "match": {"discord": {"guild_ids": ["1"]}},
                "tasks": ["*"],
                "max_tlp": "green",
            },
            {
                "name": "amber-private",
                "match": {"discord": {"guild_ids": ["2"]}},
                "tasks": ["*"],
                "max_tlp": "amber",
                "ephemeral_above_ceiling": True,
            },
            {
                "name": "limited",
                "match": {"discord": {"guild_ids": ["3"]}},
                "tasks": ["help"],
                "max_tlp": "red",
            },
        ]
    }
)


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
            AccessPolicy(TEAMS),
            ResultStore(db, config.result_retention),
        )

    return make


def request(task_name: str, team: str | None = "green", tlp: TLP = TLP.GREEN) -> Request:
    return Request(
        platform="cli",
        context=PlatformContext(channel_id="c1"),
        user_id="u1",
        team=team,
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


def _team(ceiling: TLP, ephemeral: bool) -> Team:
    return Team(
        name="t",
        match={"discord": {"guild_ids": ["1"]}},
        tasks=["*"],  # type: ignore[arg-type]
        max_tlp=ceiling,
        ephemeral_above_ceiling=ephemeral,
    )


@pytest.mark.parametrize(
    ("finding_tlp", "ceiling", "ephemeral", "expected"),
    [
        (TLP.CLEAR, TLP.GREEN, False, "visible"),
        (TLP.GREEN, TLP.GREEN, False, "visible"),
        (TLP.AMBER, TLP.GREEN, False, "withheld"),
        (TLP.AMBER, TLP.GREEN, True, "private"),
        (TLP.AMBER_STRICT, TLP.AMBER, False, "withheld"),
        (TLP.AMBER_STRICT, TLP.AMBER_STRICT, False, "visible"),
        (TLP.RED, TLP.AMBER_STRICT, True, "private"),
        (TLP.RED, TLP.RED, False, "visible"),
        (TLP.CLEAR, None, False, "visible"),
        (TLP.GREEN, None, False, "withheld"),
    ],
)
def test_tlp_decision_matrix(
    finding_tlp: TLP, ceiling: TLP | None, ephemeral: bool, expected: str
) -> None:
    """FR-TLP-03/07: the single enforcement point."""
    team = _team(ceiling, ephemeral) if ceiling else None
    outcome = apply_tlp([_finding("p", Verdict.MALICIOUS, finding_tlp)], team)
    placement = {"visible": outcome.visible, "private": outcome.private}
    if expected == "withheld":
        assert outcome.withheld == {finding_tlp: 1}
        assert not outcome.visible and not outcome.private
    else:
        assert len(placement[expected]) == 1 and not outcome.withheld


def test_rows_without_data_are_never_withheld() -> None:
    """An AMBER source with no data must not show up as a withheld AMBER result."""
    team = _team(TLP.GREEN, False)
    rows = [
        _finding(p, Verdict.UNKNOWN, TLP.AMBER, status=status)
        for p, status in (("a", "not_found"), ("b", "skipped"), ("c", "error"))
    ]
    outcome = apply_tlp(rows, team)
    assert len(outcome.visible) == 3 and not outcome.withheld


async def test_withheld_findings_do_not_shape_the_public_verdict(
    make_engine: Callable[..., Engine],
) -> None:
    engine = make_engine(
        [task("ip", ["public", "secret"])],
        [
            fake_provider("public", verdict=Verdict.HARMLESS),
            fake_provider("secret", verdict=Verdict.MALICIOUS, tlp=TLP.AMBER),
        ],
    )
    result = await engine.run(request("ip"), "8.8.8.8")
    assert result.verdict is Verdict.HARMLESS
    assert result.withheld == {TLP.AMBER: 1}
    assert result.tlp is TLP.CLEAR


async def test_private_findings_for_the_requester(make_engine: Callable[..., Engine]) -> None:
    engine = make_engine(
        [task("ip", ["secret"])], [fake_provider("secret", verdict=Verdict.MALICIOUS, tlp=TLP.RED)]
    )
    result = await engine.run(request("ip", team="amber-private"), "8.8.8.8")
    assert not result.findings and [f.provider for f in result.private_findings] == ["secret"]


async def test_result_tlp_counts_only_findings_with_data(
    make_engine: Callable[..., Engine],
) -> None:
    """FR-TLP-05: an empty AMBER 'no data' row does not make the whole result AMBER."""
    engine = make_engine(
        [task("ip", ["clear", "amber-empty"])],
        [fake_provider("clear"), fake_provider("amber-empty", configured=False, tlp=TLP.GREEN)],
    )
    result = await engine.run(request("ip"), "8.8.8.8")
    assert result.tlp is TLP.CLEAR


async def test_submit_tasks_refuse_amber_queries(make_engine: Callable[..., Engine]) -> None:
    """FR-TLP-04: an AMBER question never reaches a submit task."""
    submit = task("scan", ["scanner"], kind="submit")
    engine = make_engine([submit], [fake_provider("scanner", submit=True)])
    with pytest.raises(TaskRefusedError) as info:
        engine.prepare(request("scan", tlp=TLP.AMBER), "8.8.8.8")
    assert info.value.reason == "opsec"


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


async def test_access_is_checked_before_work(make_engine: Callable[..., Engine]) -> None:
    """FR-ACC-05."""
    engine = make_engine([task("ip", ["p"])], [fake_provider("p")])
    for team in ("limited", None):
        with pytest.raises(TaskRefusedError) as info:
            engine.prepare(request("ip", team=team), "8.8.8.8")
        assert info.value.reason == "access"
    with pytest.raises(TaskRefusedError):
        engine.prepare(request("nope"), "8.8.8.8")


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


async def test_results_are_only_visible_to_the_same_team(
    make_engine: Callable[..., Engine],
) -> None:
    engine = make_engine([task("ip", ["p"])], [fake_provider("p")])
    result = await engine.run(request("ip"), "8.8.8.8")
    assert await engine.results.get(result.id, team="green") is not None
    assert await engine.results.get(result.id, team="amber-private") is None
    assert await engine.results.get(result.id, team=None) is None
    latest = await engine.results.latest(
        platform="cli", channel_id="c1", user_id="u1", team="green"
    )
    assert latest is not None and latest.id == result.id
