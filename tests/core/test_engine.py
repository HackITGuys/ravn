"""Engine behaviour: FR-ENG-02..06, FR-TLP-02/04/05, FR-ACC-08, FR-IOC-06."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Mapping, Sequence
from typing import Any, ClassVar

import httpx
import pytest

from conftest import FakeRedis
from ravn.config import Settings
from ravn.core.cache import Cache, ReplyCache
from ravn.core.db import Database
from ravn.core.engine import Engine, LookupRefusedError, aggregate_verdict, result_tlp
from ravn.core.lookups import LookupDef, LookupSet, VerdictConfig
from ravn.core.models import ErrorType, Finding, IoC, IoCType, LookupResult, Request, Verdict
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


MD5_A = "a" * 32
SHA1_C = "c" * 40
SHA256_B = "b" * 64


class _HashStub(BaseProvider):
    """A source whose hash answer carries every hash of the file it answered about."""

    name: ClassVar[str] = "hashstub"
    display_name: ClassVar[str] = "HashStub"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.MD5, IoCType.SHA1, IoCType.SHA256})

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.calls: list[str] = []

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        self.calls.append(ioc.value)
        return self.finding(
            ioc,
            verdict=Verdict.MALICIOUS,
            facts=[fact("Seen by", "hashstub")],
            raw={"md5": MD5_A, "sha1": SHA1_C, "sha256": SHA256_B},
        )


def _hash_function() -> LookupDef:
    return LookupDef.model_validate(
        {
            "name": "hash",
            "description": "test hash function",
            "accepts": ["md5", "sha1", "sha256"],
            "providers": [{"name": "hashstub"}],
        }
    )


def _hash_engine(config: Settings, db: Database, stub: _HashStub) -> Engine:
    return Engine(
        config,
        lookup_set(_hash_function()),
        {"hashstub": stub},
        ResultStore(db, config.result_retention),
    )


async def test_run_targets_removes_duplicate_input_items(
    make_engine: Callable[..., Engine],
) -> None:
    """The same indicator twice in one request is looked up once."""
    engine = make_engine([function("ip", ["p"])], [fake_provider("p")])
    other = IoC(type=IoCType.IPV4, value="1.1.1.1", original="1.1.1.1")
    results = await engine.run_targets(request("ip"), [IOC, other, IOC])
    assert [r.ioc.value for r in results] == ["8.8.8.8", "1.1.1.1"]


async def test_a_sibling_hash_is_answered_from_the_first_lookup(
    settings_factory: Callable[..., Settings], db: Database
) -> None:
    """The MD5 lookup reveals the SHA256 of the same file: the SHA256 target costs no call."""
    config = settings_factory()
    stub = _HashStub(config, httpx.AsyncClient())
    engine = _hash_engine(config, db, stub)
    md5 = IoC(type=IoCType.MD5, value=MD5_A, original=MD5_A)
    sha = IoC(type=IoCType.SHA256, value=SHA256_B, original=SHA256_B)

    results = await engine.run_targets(request("hash"), [md5, sha, md5])

    assert len(results) == 2  # the duplicate MD5 input item was removed
    assert stub.calls == [MD5_A]  # only the MD5 was asked of the source
    aliased = results[1]
    assert aliased.ioc.value == SHA256_B
    assert aliased.verdict is Verdict.MALICIOUS
    assert all(f.cached and f.ioc.value == SHA256_B for f in aliased.findings)
    for result in results:  # both results are stored and exportable
        assert (await engine.results.get(result.id)) is not None


async def test_sibling_hashes_seed_the_provider_cache(
    settings_factory: Callable[..., Settings], db: Database
) -> None:
    """A later lookup of the SHA256 — even by a fresh engine — is a cache hit, not an API call."""
    config = settings_factory()
    cache = Cache(db)
    stub = _HashStub(config, httpx.AsyncClient(), cache=cache)
    engine = _hash_engine(config, db, stub)
    await engine.run(request("hash"), MD5_A)
    assert stub.calls == [MD5_A]

    sha = IoC(type=IoCType.SHA256, value=SHA256_B, original=SHA256_B)
    cached = await cache.get(Cache.key("hashstub", sha, {}))
    assert cached is not None and cached.ioc.value == SHA256_B

    fresh = _hash_engine(config, db, stub)  # no in-memory aliases
    result = await fresh.run(request("hash"), SHA256_B)
    assert stub.calls == [MD5_A]  # no new provider call was made
    assert all(f.cached for f in result.findings)
    assert result.findings[0].ioc.value == SHA256_B


# --- edge cases: the OPSEC matrix, verdict boundaries, circuit, cache keys ----------------


@pytest.mark.parametrize("tlp", list(TLP))
@pytest.mark.parametrize("kind", ["lookup", "scan"])
async def test_query_tlp_opsec_matrix(
    make_engine: Callable[..., Engine], tlp: TLP, kind: str
) -> None:
    """FR-TLP-04/08: AMBER and higher refuse scans and skip `discloses_query` sources."""
    engine = make_engine(
        [
            function("url", ["quiet", "loud"]),
            function("url", [], kind="scan", submit=["scanner"]),
        ],
        [
            fake_provider("quiet"),
            fake_provider("loud", discloses=True),
            fake_provider("scanner", can_submit=True),
        ],
    )
    if kind == "scan" and tlp >= TLP.AMBER:
        with pytest.raises(LookupRefusedError) as info:
            engine.prepare(request("url", tlp=tlp, kind="scan"), "8.8.8.8")
        assert info.value.reason == "opsec"
        assert info.value.params["tlp"] == "TLP:AMBER"  # the refusal names the label
        return
    result = await engine.run(request("url", tlp=tlp, kind=kind), "8.8.8.8")
    loud = next(f for f in result.findings if f.provider == "loud")
    if tlp >= TLP.AMBER:
        assert loud.status == "skipped"
        assert loud.error is not None and loud.error.type == ErrorType.OPSEC
    else:
        assert loud.status == "ok"  # below AMBER every source is asked


@pytest.mark.parametrize(
    ("findings", "weights", "expected"),
    [
        # score = sum(weight * severity) / sum(weight); >= 2.5 malicious, >= 1.5 suspicious
        (
            [("a", Verdict.MALICIOUS), ("b", Verdict.SUSPICIOUS)],
            {"a": 1, "b": 1},
            Verdict.MALICIOUS,
        ),  # 2.5
        (
            [("a", Verdict.SUSPICIOUS), ("b", Verdict.HARMLESS)],
            {"a": 1, "b": 1},
            Verdict.SUSPICIOUS,
        ),  # 1.5
        (
            [("a", Verdict.MALICIOUS), ("b", Verdict.HARMLESS)],
            {"a": 1, "b": 4},
            Verdict.HARMLESS,
        ),  # 1.4
        ([("a", Verdict.MALICIOUS)], {"a": 0}, Verdict.UNKNOWN),  # zero total weight
        ([("a", Verdict.UNKNOWN)], {}, Verdict.UNKNOWN),  # unknowns never move the needle
        ([("a", Verdict.MALICIOUS), ("b", Verdict.UNKNOWN)], {"a": 1, "b": 99}, Verdict.MALICIOUS),
    ],
)
def test_weighted_verdict_boundaries(
    findings: list[tuple[str, Verdict]], weights: dict[str, float], expected: Verdict
) -> None:
    """FR-ENG-04: the weighted strategy's thresholds are exactly 2.5 and 1.5."""
    rows = [_finding(name, verdict) for name, verdict in findings]
    config = VerdictConfig(strategy="weighted", weights=weights)
    assert aggregate_verdict(rows, config) is expected


@pytest.mark.parametrize("tlp", list(TLP))
@pytest.mark.parametrize("status", ["ok", "not_found", "error", "timeout", "skipped"])
def test_result_tlp_matrix_over_finding_tlp_and_status(tlp: TLP, status: str) -> None:
    """FR-TLP-05: only `ok` findings carry their label into the result; rows without data do not."""
    rows = [_finding("only", Verdict.MALICIOUS, tlp, status=status)]  # type: ignore[arg-type]
    assert result_tlp(rows) is (tlp if status == "ok" else TLP.CLEAR)


async def test_the_circuit_breaker_opens_after_the_configured_failures(
    make_engine: Callable[..., Engine],
) -> None:
    """FR-ENG-09: after `circuit_failures` consecutive failures the source is not called."""

    class _Flaky(BaseProvider):
        name: ClassVar[str] = "flaky"
        display_name: ClassVar[str] = "Flaky"
        ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4})
        calls: int = 0

        async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
            type(self).calls += 1
            raise ValueError("garbage response")  # a parse failure counts towards the circuit

    engine = make_engine(
        [function("ip", ["flaky"])], [_Flaky], circuit_failures=2, circuit_cooldown_seconds=60
    )
    first = await engine.run(request("ip"), "8.8.8.8")
    assert first.findings[0].status == "error" and _Flaky.calls == 1
    second = await engine.run(request("ip"), "8.8.8.8")
    assert second.findings[0].status == "error" and _Flaky.calls == 2
    third = await engine.run(request("ip"), "8.8.8.8")
    assert _Flaky.calls == 2  # the circuit is open: no third call was made
    assert third.findings[0].status == "error"
    assert third.findings[0].error is not None
    assert third.findings[0].error.type == ErrorType.CIRCUIT_OPEN


async def test_a_lookup_never_calls_submit(make_engine: Callable[..., Engine]) -> None:
    """FR-ENG-06: `submit()` is reachable only from a scan function, never from a lookup."""

    class _Submitter(BaseProvider):
        name: ClassVar[str] = "sub"
        display_name: ClassVar[str] = "Sub"
        ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4})
        supports_submit: ClassVar[bool] = True
        submit_calls: int = 0

        async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
            return self.not_found(ioc)

        async def submit(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
            type(self).submit_calls += 1
            return self.finding(ioc, verdict=Verdict.SUSPICIOUS)

    engine = make_engine([function("ip", ["sub"])], [_Submitter])
    result = await engine.run(request("ip", kind="lookup"), "8.8.8.8")
    assert [f.status for f in result.findings] == ["not_found"]
    assert _Submitter.submit_calls == 0


async def test_cache_keys_are_derived_from_the_indicator_not_the_caller(
    settings_factory: Callable[..., Settings], db: Database, fake_redis: FakeRedis
) -> None:
    """FR-ENG-08/14: the cache key holds the function and the indicator, never who asked."""
    config = settings_factory()
    stub = _HashStub(config, httpx.AsyncClient())
    engine = Engine(
        config,
        lookup_set(_hash_function()),
        {"hashstub": stub},
        ResultStore(db, config.result_retention),
        reply_cache=ReplyCache(fake_redis),
    )
    md5 = IoC(type=IoCType.MD5, value=MD5_A, original=MD5_A)
    await engine.run(request("hash", tlp=TLP.GREEN), MD5_A)
    assert stub.calls == [MD5_A]
    # A different query label (a different "caller context") is the same cache key.
    again = await engine.run(request("hash", tlp=TLP.RED), MD5_A)
    assert stub.calls == [MD5_A]  # served from the reply cache, no new provider call
    assert all(f.cached for f in again.findings)

    key = engine.reply_cache.reply_key("lookup", "hash", md5)  # type: ignore[union-attr]
    assert "hash" in key and MD5_A in key and "green" not in key and "red" not in key
    # The per-provider SQLite key is a hash of (provider, ioc, params) only.
    assert Cache.key("hashstub", md5, {}) == Cache.key("hashstub", md5, {})
    assert Cache.key("hashstub", md5, {}) != Cache.key("hashstub", md5, {"x": 1})
    other = IoC(type=IoCType.MD5, value="d" * 32, original="d" * 32)
    assert Cache.key("hashstub", md5, {}) != Cache.key("hashstub", other, {})


async def test_on_finding_streams_findings_in_completion_order(
    make_engine: Callable[..., Engine],
) -> None:
    """ADR-0019: `on_finding` fires as each provider answers; the result keeps file order."""
    providers = [
        fake_provider("slow", delay=0.2, verdict=Verdict.MALICIOUS),
        fake_provider("fast", verdict=Verdict.HARMLESS),
    ]
    engine = make_engine([function("ip", ["slow", "fast"])], providers, lookup_timeout_seconds=2)
    seen: list[str] = []

    async def on_finding(finding: Finding) -> None:
        seen.append(finding.provider)

    results = await engine.run_targets(request("ip"), [IOC], on_finding=on_finding)
    assert seen == ["fast", "slow"]  # streamed in completion order
    assert [f.provider for f in results[0].findings] == ["slow", "fast"]  # file order kept


async def test_on_finding_streams_errors_timeouts_and_skips(
    make_engine: Callable[..., Engine],
) -> None:
    """ADR-0019: every finding is streamed, including the ones that never reached a source."""
    providers = [
        fake_provider("broken", raises=RuntimeError("boom")),
        fake_provider("slow", delay=5),
    ]
    engine = make_engine(
        [function("ip", ["broken", "slow", "missing"])],
        providers,
        lookup_timeout_seconds=0.2,
    )
    seen: list[tuple[str, str]] = []

    async def on_finding(finding: Finding) -> None:
        seen.append((finding.provider, finding.status))

    await engine.run_targets(request("ip"), [IOC], on_finding=on_finding)
    assert ("broken", "error") in seen
    assert ("slow", "timeout") in seen
    assert ("missing", "skipped") in seen
    assert len(seen) == 3


async def test_on_finding_streams_cached_answers_too(
    settings_factory: Callable[..., Settings], db: Database, fake_redis: FakeRedis
) -> None:
    """ADR-0019 + FR-ENG-14: a reply served from the cache is streamed like a fresh one."""
    config = settings_factory()
    provider = fake_provider("p", verdict=Verdict.MALICIOUS)(config, httpx.AsyncClient())
    engine = Engine(
        config,
        lookup_set(function("ip", ["p"])),
        {"p": provider},
        ResultStore(db, config.result_retention),
        reply_cache=ReplyCache(fake_redis),
    )
    seen: list[tuple[str, bool]] = []

    async def on_finding(finding: Finding) -> None:
        seen.append((finding.provider, finding.cached))

    await engine.run_targets(request("ip"), [IOC], on_finding=on_finding)
    await engine.run_targets(request("ip"), [IOC], on_finding=on_finding)
    assert seen == [("p", False), ("p", True)]
