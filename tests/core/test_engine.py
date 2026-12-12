"""Engine behaviour: FR-ENG-02..06, FR-TLP-02/04/05, FR-ACC-08, FR-IOC-06."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping, Sequence
from typing import Any, ClassVar

import httpx
import pytest

from ravn.config import Settings
from ravn.core.db import Database
from ravn.core.engine import Engine, LookupRefusedError, aggregate_verdict, result_tlp
from ravn.core.lookups import LookupDef, LookupSet, VerdictConfig
from ravn.core.models import Finding, IoC, IoCType, LookupResult, Request, Verdict
from ravn.core.stores import ResultStore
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
    types: frozenset[IoCType] = frozenset({IoCType.IPV4, IoCType.DOMAIN, IoCType.URL}),
    can_submit: bool = False,
    status: str = "ok",
) -> type[BaseProvider]:
    class Fake(BaseProvider):
        ioc_types: ClassVar[frozenset[IoCType]] = types
        default_tlp: ClassVar[TLP] = tlp
        discloses_query: ClassVar[bool] = discloses
        supports_submit: ClassVar[bool] = can_submit

        def is_configured(self) -> bool:
            return configured

        async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
            await asyncio.sleep(delay)
            if raises is not None:
                raise raises
            if status != "ok":
                return self.finding(ioc, status=status)  # type: ignore[arg-type]
            return self.finding(ioc, verdict=verdict, facts=[fact("Label", name)])

        async def submit(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
            return self.finding(ioc, verdict=Verdict.SUSPICIOUS, facts=[fact("Submitted to", name)])

    Fake.name = name
    Fake.display_name = name.upper()
    return Fake


def function(
    name: str,
    providers: Sequence[str | dict[str, Any]],
    *,
    kind: str = "lookup",
    submit: Sequence[str | dict[str, Any]] = (),
    **extra: Any,
) -> LookupDef:
    def refs(items: Sequence[str | dict[str, Any]]) -> list[dict[str, Any]]:
        return [p if isinstance(p, dict) else {"name": p} for p in items]

    return LookupDef.model_validate(
        {
            "name": name,
            "kind": kind,
            "description": "test function",
            "accepts": ["ipv4"],
            "providers": refs(providers),
            "submit": refs(submit),
            **extra,
        }
    )


def lookup_set(*definitions: LookupDef) -> LookupSet:
    return LookupSet(
        lookups={d.name: d for d in definitions if d.kind == "lookup"},
        scans={d.name: d for d in definitions if d.kind == "scan"},
    )


@pytest.fixture
def make_engine(settings_factory: Callable[..., Settings], db: Database) -> Callable[..., Engine]:
    def make(
        definitions: Sequence[LookupDef], providers: Sequence[type[BaseProvider]], **settings: Any
    ) -> Engine:
        config = settings_factory(**settings)
        client = httpx.AsyncClient()
        instances = {cls.name: cls(config, client) for cls in providers}
        return Engine(
            config,
            lookup_set(*definitions),
            instances,
            ResultStore(db, config.result_retention),
        )

    return make


def request(name: str, tlp: TLP = TLP.GREEN, kind: str = "lookup") -> Request:
    return Request(lookup=name, kind=kind, query_tlp=tlp)  # type: ignore[arg-type]


async def test_partial_results_keep_lookup_order(make_engine: Callable[..., Engine]) -> None:
    """FR-ENG-02/03: one failing, slow or unconfigured source never fails the lookup."""
    providers = [
        fake_provider("ok", verdict=Verdict.MALICIOUS),
        fake_provider("unconfigured", configured=False),
        fake_provider("hidden", configured=False),
        fake_provider("broken", raises=RuntimeError("boom")),
        fake_provider("slow", delay=5),
    ]
    engine = make_engine(
        [
            function(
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
        lookup_timeout_seconds=0.3,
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
        [function("ip", ["slow"])], [fake_provider("slow", delay=1)], provider_timeout_seconds=0.05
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
        [function("ip", ["public", "labelled"])],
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
        [function("ip", ["clear", "green-empty"])],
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


async def test_scans_refuse_amber_queries(make_engine: Callable[..., Engine]) -> None:
    """FR-TLP-04: an AMBER question never reaches a scan (ADR-0010)."""
    scan = function("url", [], kind="scan", submit=["scanner"])
    engine = make_engine([function("url", []), scan], [fake_provider("scanner", can_submit=True)])
    with pytest.raises(LookupRefusedError) as info:
        engine.prepare(request("url", tlp=TLP.AMBER, kind="scan"), "8.8.8.8")
    assert info.value.reason == "opsec"
    green = engine.prepare(request("url", tlp=TLP.GREEN, kind="scan"), "8.8.8.8")
    assert green.definition.kind == "scan"


async def test_a_scan_submits_only_when_nothing_was_found(
    make_engine: Callable[..., Engine],
) -> None:
    """ADR-0010: an existing report means no scan, so an already-known URL costs nothing."""
    providers = [
        fake_provider("known", verdict=Verdict.SUSPICIOUS),
        fake_provider("scan", can_submit=True),
    ]
    engine = make_engine(
        [function("url", ["known"]), function("url", [], kind="scan", submit=["scan"])], providers
    )
    found = await engine.run(request("url", kind="scan"), "8.8.8.8")
    assert [f.provider for f in found.findings] == ["known"]

    engine = make_engine(
        [function("url", ["empty"]), function("url", [], kind="scan", submit=["scan"])],
        [fake_provider("empty", status="not_found"), fake_provider("scan", can_submit=True)],
    )
    submitted = await engine.run(request("url", kind="scan"), "8.8.8.8")
    assert [f.provider for f in submitted.findings] == ["empty", "scan"]
    assert submitted.verdict is Verdict.SUSPICIOUS


async def test_disclosing_sources_are_skipped_for_amber_queries(
    make_engine: Callable[..., Engine],
) -> None:
    engine = make_engine(
        [function("ip", ["quiet", "loud"])],
        [fake_provider("quiet"), fake_provider("loud", discloses=True)],
    )
    amber = await engine.run(request("ip", tlp=TLP.AMBER), "8.8.8.8")
    assert [(f.provider, f.status) for f in amber.findings] == [
        ("quiet", "ok"),
        ("loud", "skipped"),
    ]
    green = await engine.run(request("ip", tlp=TLP.GREEN), "8.8.8.8")
    assert [f.status for f in green.findings] == ["ok", "ok"]


async def test_unknown_functions_are_refused(make_engine: Callable[..., Engine]) -> None:
    engine = make_engine([function("ip", ["p"])], [fake_provider("p")])
    with pytest.raises(LookupRefusedError) as info:
        engine.prepare(request("nope"), "8.8.8.8")
    assert info.value.reason == "unknown"
    assert engine.functions.get("lookup", "ip") is not None
    assert engine.functions.get("lookup", "nope") is None
    assert engine.functions.get("scan", "ip") is None


async def test_lookup_results_are_addressed_by_their_own_id(
    make_engine: Callable[..., Engine],
) -> None:
    """FR-ACC-08: results are not scoped; anyone with the token may export one by ID."""
    engine = make_engine([function("ip", ["p"])], [fake_provider("p")])
    result = await engine.run(request("ip"), "8.8.8.8")
    stored = await engine.results.get(result.id)
    assert stored is not None and stored.id == result.id and stored.lookup == "ip"
    assert await engine.results.get("0190-does-not-exist") is None
    assert isinstance(result, LookupResult)
