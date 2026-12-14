"""Provider inventory, the reachability probe and the health report (NFR-OPS-03).

The probe is tested against a listener on 127.0.0.1: loopback is the only network the suite
allows (tests/conftest.py blocks every other connection).
"""

from __future__ import annotations

import asyncio
import json
import socket
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Any, ClassVar

import httpx
import pytest

from ravn.config import Settings
from ravn.core.models import Finding, IoC, IoCType
from ravn.health import (
    Endpoint,
    HealthChecker,
    ProbeOutcome,
    build_report,
    endpoints_for,
    health_state,
    probe_endpoint,
    provider_statuses,
)
from ravn.providers.base import BaseProvider, LastCall
from ravn.services import build_services
from ravn.util import utcnow

Probe = Callable[[str, int, float], Awaitable[ProbeOutcome]]


class _Stub(BaseProvider):
    """A provider that declares one endpoint and is never called for real."""

    name: ClassVar[str] = "stub_a"
    display_name: ClassVar[str] = "Stub A"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4})
    base_urls: ClassVar[tuple[str, ...]] = ("https://api.example.test/v1/",)

    async def lookup(self, ioc: IoC, params: Any) -> Finding:  # pragma: no cover - not called
        return self.not_found(ioc)


class _Sibling(_Stub):
    name: ClassVar[str] = "stub_b"
    display_name: ClassVar[str] = "Stub B"


class _NeedsCredential(_Stub):
    name: ClassVar[str] = "stub_needs_key"
    display_name: ClassVar[str] = "Stub Needs Key"
    credential_attr: ClassVar[str] = "shodan_api_key"


class _LocalStub(_Stub):
    name: ClassVar[str] = "stub_local"
    display_name: ClassVar[str] = "Stub Local"
    base_urls: ClassVar[tuple[str, ...]] = ()


def _stub(cls: type[BaseProvider], settings: Settings, client: httpx.AsyncClient) -> BaseProvider:
    return cls(settings, client, wait_scale=0)


@asynccontextmanager
async def _listener() -> AsyncIterator[int]:
    """A TCP listener on loopback; yields its port."""

    async def handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        writer.close()
        await writer.wait_closed()

    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    sockets = server.sockets or []
    port = int(sockets[0].getsockname()[1])
    try:
        yield port
    finally:
        server.close()
        await server.wait_closed()


def _closed_port() -> int:
    """A port nothing listens on (bound, then released)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


async def test_probe_endpoint_times_a_reachable_endpoint() -> None:
    async with _listener() as port:
        outcome = await probe_endpoint("127.0.0.1", port, 2.0)
    assert outcome.reachable is True
    assert outcome.latency_ms is not None and outcome.latency_ms >= 0
    assert outcome.error is None


async def test_probe_endpoint_reports_an_unreachable_endpoint() -> None:
    outcome = await probe_endpoint("127.0.0.1", _closed_port(), 2.0)
    assert outcome.reachable is False
    assert outcome.error


def test_endpoints_are_deduplicated_across_providers(
    settings: Settings, http_client: httpx.AsyncClient
) -> None:
    """Several providers ask one host; that is one endpoint to probe."""
    providers = {
        "stub_a": _stub(_Stub, settings, http_client),
        "stub_b": _stub(_Sibling, settings, http_client),
        "stub_local": _stub(_LocalStub, settings, http_client),
    }
    assert endpoints_for(providers) == [
        Endpoint(host="api.example.test", port=443, providers=["stub_a", "stub_b"])
    ]


def test_endpoint_target_follows_the_declared_port_and_scheme(
    settings: Settings, http_client: httpx.AsyncClient
) -> None:
    class _SelfHosted(_Stub):
        base_urls: ClassVar[tuple[str, ...]] = ("http://misp.local:8080/api/",)

    endpoints = endpoints_for({"stub_a": _stub(_SelfHosted, settings, http_client)})
    assert endpoints == [Endpoint(host="misp.local", port=8080, providers=["stub_a"])]


async def test_the_check_records_latency_for_every_endpoint(
    settings_factory: Callable[..., Settings], http_client: httpx.AsyncClient
) -> None:
    settings = settings_factory(health_check_interval=timedelta(minutes=1))
    providers = {
        "stub_a": _stub(_Stub, settings, http_client),
        "stub_local": _stub(_LocalStub, settings, http_client),
    }

    async def probe(host: str, port: int, seconds: float) -> ProbeOutcome:
        return ProbeOutcome(reachable=True, latency_ms=12.5)

    checker = HealthChecker(settings, providers, probe=probe)
    assert checker.enabled is True
    assert [item.status for item in checker.snapshot()] == ["unknown"]  # nothing has run yet

    snapshot = await checker.run_once()

    assert len(snapshot) == 1
    assert snapshot[0].endpoint == "api.example.test:443"
    assert snapshot[0].status == "ok"
    assert snapshot[0].latency_ms == 12.5
    assert snapshot[0].checked_at is not None
    assert checker.last_check is not None


async def test_run_forever_checks_at_once_and_waits_for_the_interval(
    settings_factory: Callable[..., Settings], http_client: httpx.AsyncClient
) -> None:
    """The loop probes at start-up, then sleeps for the interval (NFR-OPS-03)."""
    settings = settings_factory(health_check_interval=timedelta(hours=1))

    async def probe(host: str, port: int, seconds: float) -> ProbeOutcome:
        return ProbeOutcome(reachable=True, latency_ms=1.0)

    checker = HealthChecker(settings, {"stub_a": _stub(_Stub, settings, http_client)}, probe=probe)

    with pytest.raises(TimeoutError):  # still running: it waits an hour for the next pass
        await asyncio.wait_for(checker.run_forever(), timeout=0.05)

    assert checker.last_check is not None
    assert checker.snapshot()[0].status == "ok"


async def test_a_failing_probe_is_reported_not_raised(
    settings_factory: Callable[..., Settings], http_client: httpx.AsyncClient
) -> None:
    settings = settings_factory(health_check_interval=timedelta(minutes=1))

    async def probe(host: str, port: int, seconds: float) -> ProbeOutcome:
        raise RuntimeError("boom")

    checker = HealthChecker(settings, {"stub_a": _stub(_Stub, settings, http_client)}, probe=probe)
    snapshot = await checker.run_once()
    assert snapshot[0].status == "failed"
    assert snapshot[0].error == "boom"


async def test_the_check_can_be_switched_off(
    settings_factory: Callable[..., Settings], http_client: httpx.AsyncClient
) -> None:
    settings = settings_factory(health_check_interval=timedelta(0))

    async def probe(host: str, port: int, seconds: float) -> ProbeOutcome:
        raise AssertionError("must not probe when the check is off")

    checker = HealthChecker(settings, {"stub_a": _stub(_Stub, settings, http_client)}, probe=probe)
    assert checker.enabled is False
    assert (await checker.run_once())[0].status == "unknown"
    assert checker.last_check is None


def _checker(
    settings: Settings, providers: dict[str, BaseProvider], reachable: bool
) -> HealthChecker:
    """A checker whose probes all answer `reachable`."""

    async def probe(host: str, port: int, seconds: float) -> ProbeOutcome:
        return ProbeOutcome(reachable=reachable, latency_ms=1.0 if reachable else None)

    return HealthChecker(settings, providers, probe=probe)


async def test_health_state_follows_the_database_and_the_probes(
    settings_factory: Callable[..., Settings], http_client: httpx.AsyncClient
) -> None:
    settings = settings_factory(health_check_interval=timedelta(minutes=1))
    providers = {"stub_a": _stub(_Stub, settings, http_client)}

    assert health_state("unavailable", _checker(settings, providers, True), providers) == "failing"

    up = _checker(settings, providers, True)
    assert health_state("ok", up, providers) == "unknown"  # no check has run yet
    await up.run_once()
    assert health_state("ok", up, providers) == "ok"

    down = _checker(settings, providers, False)
    await down.run_once()
    assert health_state("ok", down, providers) == "degraded"


async def test_an_endpoint_only_counts_when_a_ready_provider_needs_it(
    settings_factory: Callable[..., Settings], http_client: httpx.AsyncClient
) -> None:
    """A source that is not configured cannot degrade the program."""
    settings = settings_factory(health_check_interval=timedelta(minutes=1))
    providers = {"stub_needs_key": _stub(_NeedsCredential, settings, http_client)}
    checker = _checker(settings, providers, False)
    await checker.run_once()
    assert checker.snapshot()[0].status == "failed"
    assert health_state("ok", checker, providers) == "ok"


async def test_provider_statuses_are_ready_or_disabled_with_a_reason(
    settings_factory: Callable[..., Settings],
) -> None:
    built = build_services(
        settings_factory(api_token="t", providers_disabled="c99_whois"), database=":memory:"
    )
    try:
        statuses = provider_statuses(built.settings, built.providers)
        by_name = {status.name: status for status in statuses}

        assert len(by_name) == 26  # the whole registry, enabled or not
        assert by_name["c99_whois"].state == "disabled"  # switched off by name
        assert "RAVN_PROVIDERS_DISABLED" in (by_name["c99_whois"].reason or "")
        assert by_name["abuseipdb"].state == "disabled"  # built, but no credential
        assert "RAVN_ABUSEIPDB_API_KEY" in (by_name["abuseipdb"].reason or "")
        assert {status.state for status in statuses} <= {"ready", "disabled"}
        assert by_name["local_intel"].state == "ready"
        assert by_name["local_intel"].reason is None
        assert by_name["abuseipdb"].tlp == "TLP:CLEAR"
        assert by_name["virustotal"].tlp == "TLP:GREEN"
        assert "ipv4" in by_name["shodan"].ioc_types
        assert by_name["shodan"].circuit == "closed"
        assert by_name["shodan"].remaining_today is None  # no daily quota on that source
        assert [status.name for status in statuses] == sorted(by_name)
    finally:
        await built.aclose()


async def test_provider_statuses_show_the_circuit_and_the_last_call(
    settings_factory: Callable[..., Settings],
) -> None:
    built = build_services(settings_factory(api_token="t"), database=":memory:")
    try:
        provider = built.providers["local_intel"]
        provider.last_call = LastCall(status="ok", duration_ms=7, at=utcnow())
        for _ in range(built.settings.circuit_failures):
            provider.circuit.record_failure()

        status = next(
            item
            for item in provider_statuses(built.settings, built.providers)
            if item.name == "local_intel"
        )

        assert status.circuit == "open"
        assert status.last_call is not None
        assert status.last_call.status == "ok"
        assert status.last_call.duration_ms == 7
    finally:
        await built.aclose()


async def test_build_report_carries_program_status_and_the_inventory(
    settings_factory: Callable[..., Settings],
) -> None:
    built = build_services(settings_factory(api_token="t"), database=":memory:")
    try:
        built.health = _checker(built.settings, built.providers, True)
        kwargs: dict[str, Any] = {
            "providers": built.providers,
            "checker": built.health,
            "db": built.db,
            "started_at": built.started_at,
        }

        report = await build_report(**kwargs)

        assert report.status == "unknown"  # no probe has run yet
        assert report.database == "ok"
        assert report.probes.enabled is True
        assert report.probes.endpoints  # the registry declares endpoints
        assert report.uptime_seconds >= 0
        assert set(report.model_dump()) == {
            "status",
            "version",
            "started_at",
            "uptime_seconds",
            "database",
            "probes",
        }
        assert "providers" not in json.dumps(report.model_dump(), default=str)  # no inventory
        assert any(endpoint.status == "unknown" for endpoint in report.probes.endpoints)

        await built.health.run_once()
        report = await build_report(**kwargs)

        assert report.status in {"ok", "degraded"}
        assert all(endpoint.checked_at is not None for endpoint in report.probes.endpoints)
    finally:
        await built.aclose()


async def test_build_report_says_failing_when_the_database_is_gone(
    settings_factory: Callable[..., Settings], monkeypatch: pytest.MonkeyPatch
) -> None:
    built = build_services(settings_factory(api_token="t"), database=":memory:")
    try:

        async def broken(sql: str, *params: Any) -> Any:
            raise RuntimeError("database is gone")

        monkeypatch.setattr(built.db, "fetchone", broken)
        report = await build_report(
            providers=built.providers,
            checker=_checker(built.settings, built.providers, True),
            db=built.db,
            started_at=built.started_at,
        )
        assert report.status == "failing"
        assert report.database == "unavailable"
    finally:
        await built.aclose()
