"""Provider inventory, reachability probes and program status (NFR-OPS-03).

Two answers with two audiences:

- `GET /health` is open, so it carries **no configuration**: status, version, uptime, database
  state and a lean reachability summary (when the last check ran, which endpoints answered and
  how fast). An anonymous caller learns nothing about which sources are configured.
- `GET /providers` is behind the bearer token and holds the inventory: state, reason, limits,
  circuit breaker and last call.

The check opens a **TCP connection** to each endpoint a provider declares and times it. No
credential is used, no indicator is sent and no quota is spent: it says whether a source is
reachable and how fast, not whether a query would succeed. Ravn only ever probes a host a
provider declared itself, never one a caller supplied (NFR-SEC-02).
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections.abc import Awaitable, Callable, Mapping
from datetime import datetime
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from ravn import __version__
from ravn.config import Settings
from ravn.core.db import Database
from ravn.core.ratelimit import RateLimit
from ravn.logging import get_logger
from ravn.providers import PROVIDERS
from ravn.providers.base import BaseProvider, LastCall
from ravn.util import utcnow

log = get_logger(__name__)

DEFAULT_HTTPS_PORT = 443
DEFAULT_HTTP_PORT = 80
MAX_ERROR_LENGTH = 200

ProviderState = Literal["ready", "disabled"]
ProbeState = Literal["ok", "failed", "unknown"]
HealthState = Literal["ok", "degraded", "failing", "unknown"]
DatabaseState = Literal["ok", "unavailable"]


class ProbeOutcome(BaseModel):
    """What one TCP probe saw."""

    reachable: bool
    latency_ms: float | None = None
    error: str | None = None


class Endpoint(BaseModel):
    """One host:port that providers call, and which providers call it."""

    host: str
    port: int
    providers: list[str]

    @property
    def label(self) -> str:
        return f"{self.host}:{self.port}"


class EndpointProbe(BaseModel):
    """One endpoint's last probe, and nothing about the providers that use it.

    `endpoint` is `host:port`. `status` is `ok`, `failed`, or `unknown` before the first pass.
    `latency_ms` is the round trip: TCP connect, DNS and handshake included.
    `error` says why a probe failed; it is kept for the log line and excluded from JSON.
    """

    endpoint: str
    status: ProbeState = "unknown"
    latency_ms: float | None = None
    checked_at: datetime | None = None
    error: str | None = Field(default=None, exclude=True)


class RateLimitInfo(BaseModel):
    per_second: float | None = None
    per_minute: float | None = None
    per_hour: float | None = None
    per_day: int | None = None


class LastCallInfo(BaseModel):
    status: str
    duration_ms: int
    at: datetime


class ProviderStatus(BaseModel):
    """One source in the registry, as `GET /providers` reports it."""

    name: str
    display_name: str
    state: ProviderState
    reason: str | None = None
    """Why the provider is not ready, in the operator's words; null when it is."""
    ioc_types: list[str]
    lookup: bool
    submit: bool
    free_tier: bool
    tlp: str
    """TLP of this provider's findings, as a canonical label."""
    discloses_query: bool
    rate_limit: RateLimitInfo
    remaining_today: int | None = None
    """Calls left in the daily quota; null when the source has none."""
    circuit: str | None = None
    """`closed`, `open` (paused after repeated failures) or `half-open`; null when not built."""
    last_call: LastCallInfo | None = None


class ProbeReport(BaseModel):
    """The reachability summary. Endpoints and timings only: no provider is named."""

    enabled: bool
    interval_seconds: float
    timeout_seconds: float
    last_check: datetime | None
    """When the last full pass finished; null when none has run."""
    endpoints: list[EndpointProbe]


class HealthReport(BaseModel):
    """The `GET /health` answer: the program's own state and the probe summary.

    It deliberately carries no configuration. The provider inventory lives behind the bearer
    token on `GET /providers`; an unauthenticated caller must not learn which sources exist.
    """

    status: HealthState
    """`ok`, `degraded` (a source a ready provider needs did not answer), `failing` (the
    database is unreachable) or `unknown` (no check has run yet)."""
    version: str
    started_at: datetime
    uptime_seconds: float
    database: DatabaseState
    probes: ProbeReport


async def probe_endpoint(host: str, port: int, seconds: float) -> ProbeOutcome:
    """Time a TCP connection, DNS lookup and handshake included."""
    started = time.monotonic()
    try:
        async with asyncio.timeout(seconds):
            _, writer = await asyncio.open_connection(host, port)
            writer.close()
            await writer.wait_closed()
    except TimeoutError:
        return ProbeOutcome(
            reachable=False, latency_ms=_elapsed_ms(started), error="no answer in time"
        )
    except OSError as exc:
        return ProbeOutcome(reachable=False, latency_ms=_elapsed_ms(started), error=_describe(exc))
    return ProbeOutcome(reachable=True, latency_ms=_elapsed_ms(started))


def _elapsed_ms(started: float) -> float:
    return round((time.monotonic() - started) * 1000, 1)


def _describe(exc: BaseException) -> str:
    return (str(exc) or type(exc).__name__)[:MAX_ERROR_LENGTH]


def _target(url: str) -> tuple[str, int] | None:
    """`(host, port)` for a declared base URL, or None when it names no host."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if not parts.hostname:
        return None
    default = DEFAULT_HTTP_PORT if parts.scheme == "http" else DEFAULT_HTTPS_PORT
    return parts.hostname, port or default


def endpoints_for(providers: Mapping[str, BaseProvider]) -> list[Endpoint]:
    """Every distinct endpoint the enabled providers declare, sorted by host."""
    shared: dict[tuple[str, int], set[str]] = {}
    for name, provider in providers.items():
        for url in provider.allowed_base_urls():
            target = _target(url)
            if target is not None:
                shared.setdefault(target, set()).add(name)
    return [
        Endpoint(host=host, port=port, providers=sorted(names))
        for (host, port), names in sorted(shared.items())
    ]


class HealthChecker:
    """The background reachability check. One pass probes every distinct endpoint."""

    def __init__(
        self,
        settings: Settings,
        providers: Mapping[str, BaseProvider],
        *,
        probe: Callable[[str, int, float], Awaitable[ProbeOutcome]] = probe_endpoint,
        clock: Callable[[], datetime] = utcnow,
    ) -> None:
        self.endpoints = endpoints_for(providers)
        self.interval = settings.health_check_interval.total_seconds()
        self.timeout = settings.health_probe_timeout_seconds
        self.last_check: datetime | None = None
        self._probe = probe
        self._clock = clock
        self._results: dict[str, EndpointProbe] = {
            endpoint.label: EndpointProbe(endpoint=endpoint.label) for endpoint in self.endpoints
        }
        self._lock = asyncio.Lock()

    @property
    def enabled(self) -> bool:
        """RAVN_HEALTH_CHECK_INTERVAL=0 switches the check off."""
        return self.interval > 0

    def snapshot(self) -> list[EndpointProbe]:
        return [self._results[endpoint.label] for endpoint in self.endpoints]

    async def run_once(self) -> list[EndpointProbe]:
        """Probe every endpoint once and replace the snapshot. Returns the new snapshot."""
        if not self.enabled:
            return self.snapshot()
        async with self._lock:
            previous = {probe.endpoint: probe.status for probe in self.snapshot()}
            probes = await asyncio.gather(*(self._check(endpoint) for endpoint in self.endpoints))
            self._results = {probe.endpoint: probe for probe in probes}
            self.last_check = self._clock()
        unreachable = sum(1 for probe in probes if probe.status == "failed")
        log.notice(
            "reachability check",
            extra={"endpoints": len(probes), "unreachable": unreachable},
        )
        for probe in probes:
            if probe.status == "failed" and previous.get(probe.endpoint) != "failed":
                log.warning(
                    "endpoint unreachable",
                    extra={"endpoint": probe.endpoint, "error": probe.error},
                )
            elif probe.status == "ok" and previous.get(probe.endpoint) == "failed":
                log.notice("endpoint reachable again", extra={"endpoint": probe.endpoint})
        return self.snapshot()

    async def run_forever(self) -> None:
        """Check now, then every `RAVN_HEALTH_CHECK_INTERVAL`."""
        while True:
            with contextlib.suppress(Exception):
                await self.run_once()
            await asyncio.sleep(self.interval)

    async def _check(self, endpoint: Endpoint) -> EndpointProbe:
        checked_at = self._clock()
        try:
            outcome = await self._probe(endpoint.host, endpoint.port, self.timeout)
        except Exception as exc:  # a probe must never break the loop
            outcome = ProbeOutcome(reachable=False, error=_describe(exc))
        return EndpointProbe(
            endpoint=endpoint.label,
            status="ok" if outcome.reachable else "failed",
            latency_ms=outcome.latency_ms,
            checked_at=checked_at,
            error=outcome.error,
        )


def _rate_limit_info(limit: RateLimit) -> RateLimitInfo:
    return RateLimitInfo(
        per_second=limit.per_second,
        per_minute=limit.per_minute,
        per_hour=limit.per_hour,
        per_day=limit.per_day,
    )


def _last_call_info(call: LastCall | None) -> LastCallInfo | None:
    if call is None:
        return None
    return LastCallInfo(status=call.status, duration_ms=call.duration_ms, at=call.at)


def provider_statuses(
    settings: Settings, providers: Mapping[str, BaseProvider]
) -> list[ProviderStatus]:
    """Every provider in the registry, sorted by name, whether or not it is built.

    A provider is `ready` or `disabled`. Disabled covers both ways a source can be off: it was
    not built because RAVN_PROVIDERS_DISABLED names it, or it was built and is missing its
    credential or URL. `reason` tells the two apart, in words the operator can act on.
    """
    statuses: list[ProviderStatus] = []
    for name in sorted(PROVIDERS):
        cls = PROVIDERS[name]
        instance = providers.get(name)
        ready = instance is not None and instance.is_configured()
        statuses.append(
            ProviderStatus(
                name=name,
                display_name=cls.display_name,
                state="ready" if ready else "disabled",
                reason=_disabled_reason(instance, ready),
                ioc_types=sorted(ioc.value for ioc in cls.ioc_types),
                lookup=cls.supports_lookup,
                submit=cls.supports_submit,
                free_tier=cls.free_tier,
                tlp=instance.tlp.label if instance is not None else cls.default_tlp.label,
                discloses_query=cls.discloses_query,
                rate_limit=_rate_limit_info(
                    instance.effective_rate_limit() if instance is not None else cls.rate_limit
                ),
                remaining_today=(
                    instance.limiter.remaining_today if instance is not None else None
                ),
                circuit=instance.circuit.state if instance is not None else None,
                last_call=(_last_call_info(instance.last_call) if instance is not None else None),
            )
        )
    return statuses


def _disabled_reason(instance: BaseProvider | None, ready: bool) -> str | None:
    """Why a provider is disabled, or None when it is ready."""
    if ready:
        return None
    if instance is None:
        return "switched off in RAVN_PROVIDERS_DISABLED"
    return instance.unconfigured_reason()


def health_state(
    state: DatabaseState, checker: HealthChecker, providers: Mapping[str, BaseProvider]
) -> HealthState:
    if state != "ok":
        return "failing"
    if not checker.enabled:
        return "ok"
    if checker.last_check is None:
        return "unknown"
    ready = {name for name, provider in providers.items() if provider.is_configured()}
    probes = {probe.endpoint: probe for probe in checker.snapshot()}
    for endpoint in checker.endpoints:
        probe = probes.get(endpoint.label)
        if probe is not None and probe.status == "failed" and set(endpoint.providers) & ready:
            return "degraded"
    return "ok"


async def build_report(
    *,
    providers: Mapping[str, BaseProvider],
    checker: HealthChecker,
    db: Database,
    started_at: datetime,
) -> HealthReport:
    """The `GET /health` answer: program state and the reachability summary.

    `providers` is read only to decide whether an unreachable endpoint matters. Nothing about
    it is returned: that is `provider_statuses()` and `GET /providers`.
    """
    try:
        await db.fetchone("SELECT 1")
        database: DatabaseState = "ok"
    except Exception:
        database = "unavailable"
    now = utcnow()
    return HealthReport(
        status=health_state(database, checker, providers),
        version=__version__,
        started_at=started_at,
        uptime_seconds=round((now - started_at).total_seconds(), 1),
        database=database,
        probes=ProbeReport(
            enabled=checker.enabled,
            interval_seconds=checker.interval,
            timeout_seconds=checker.timeout,
            last_check=checker.last_check,
            endpoints=checker.snapshot(),
        ),
    )
