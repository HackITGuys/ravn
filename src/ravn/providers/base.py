"""Provider base classes (docs/architecture.md §5).

The engine calls `BaseProvider.run()`. It goes through the cache, the circuit breaker, the
rate limiter and the timeout, and turns every exception into an error/timeout `Finding`,
so provider code can simply let HTTP and parsing errors raise.
"""

from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, ClassVar

import httpx

from ravn.config import Settings
from ravn.core.cache import Cache
from ravn.core.models import (
    ErrorInfo,
    ErrorType,
    Fact,
    Finding,
    FindingStatus,
    IoC,
    IoCType,
    Verdict,
)
from ravn.core.ratelimit import CircuitBreaker, Limiter, QuotaExhaustedError, RateLimit
from ravn.intel.store import IntelStore
from ravn.intel.tlp import TLP
from ravn.logging import get_logger
from ravn.metrics import PROVIDER_CALLS
from ravn.util import parse_duration, utcnow

log = get_logger(__name__)

MAX_TAGS = 20
MAX_TAG_LENGTH = 64


@dataclass(frozen=True)
class LastCall:
    """The outcome of the last call that actually reached the source.

    Cache hits, skips and refusals do not update it, so `GET /providers` shows how the source
    itself last behaved, not how the engine answered.
    """

    status: FindingStatus
    duration_ms: int
    at: datetime


def _env_name(setting: str) -> str:
    """`c99_api_key` -> `RAVN_C99_API_KEY`, the variable an operator has to set."""
    return "RAVN_" + setting.upper()


class UnsafeURLError(Exception):
    """A provider tried to call a URL outside its `base_urls` (SSRF guard, NFR-SEC-02)."""


class ProviderError(Exception):
    """A failure a provider has already translated into a user-facing message.

    Vendor SDKs raise exception types of their own. Providers catch those and raise this,
    so that the message an operator reads does not depend on which SDK a source uses
    ([ADR-0003](../docs/adr/0003-sdk-policy.md)).
    """


class ProviderHTTP:
    """HTTP for one provider: allowlist, rate limiting and retries on 429/5xx."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        base_urls: Sequence[str],
        limiter: Limiter,
        *,
        max_retries: int = 2,
        backoff: float = 0.5,
        max_wait: float = 30.0,
        wait_scale: float = 1.0,
    ) -> None:
        self._client = client
        self.base_urls = tuple(base_urls)
        self._limiter = limiter
        self._max_retries = max_retries
        self._backoff = backoff
        self._max_wait = max_wait
        self._wait_scale = wait_scale

    def check(self, url: str) -> None:
        if not any(base.endswith("/") and url.startswith(base) for base in self.base_urls):
            raise UnsafeURLError(url.split("?", 1)[0])

    async def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        self.check(url)
        attempt = 0
        while True:
            await self._limiter.acquire()
            response = await self._client.request(method, url, **kwargs)
            retryable = response.status_code == 429 or response.status_code >= 500
            if not retryable or attempt >= self._max_retries:
                return response
            if response.status_code == 429:
                delay = _retry_after(response.headers.get("Retry-After"), self._backoff)
            else:
                delay = self._backoff * 2**attempt
            attempt += 1
            await asyncio.sleep(min(delay, self._max_wait) * self._wait_scale)

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("POST", url, **kwargs)


def _retry_after(value: str | None, default: float) -> float:
    try:
        return max(0.0, float(value)) if value else default
    except ValueError:
        return default  # HTTP-date form: fall back to the normal backoff


_STATUS_MESSAGES = {
    401: "authentication failed (check the API key)",
    403: "access denied by the source",
    429: "rate limited by the source",
}


class BaseProvider(ABC):
    name: ClassVar[str]
    display_name: ClassVar[str]
    ioc_types: ClassVar[frozenset[IoCType]]
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    discloses_query: ClassVar[bool] = False
    about: ClassVar[str] = ""
    """One line for LLM agents (ADR-0019): what this source looks up, e.g. "checks file
    hashes against the MalwareBazaar malware sample database". Empty falls back to a generic
    line built from `display_name` in `core/agent.py`."""
    score_meaning: ClassVar[str] = ""
    """What this source's `score` means. Empty falls back to the generic 0-100
    abuse-confidence text in `core/agent.py`."""
    rate_limit: ClassVar[RateLimit] = RateLimit()
    cache_ttl: ClassVar[timedelta] = timedelta(hours=1)
    timeout_seconds: ClassVar[float | None] = None
    """Default timeout for this provider; None = RAVN_PROVIDER_TIMEOUT_SECONDS."""
    base_urls: ClassVar[tuple[str, ...]] = ()
    supports_lookup: ClassVar[bool] = True
    supports_submit: ClassVar[bool] = False
    credential_attr: ClassVar[str | None] = None
    """Settings field that must be set for the provider to run; None = no credential."""
    required_settings: ClassVar[tuple[str, ...]] = ()
    """Further settings that must be set, e.g. a self-hosted URL.

    A provider whose credential is missing is disabled: the engine never calls it and
    reports "not configured: set RAVN_<NAME>". Sources that answer without a credential
    declare none (and set `free_tier` when they work better with one)."""
    free_tier: ClassVar[bool] = False
    """The source answers without the credential, at a lower quota."""

    def __init__(
        self,
        settings: Settings,
        client: httpx.AsyncClient,
        *,
        cache: Cache | None = None,
        store: IntelStore | None = None,
        wait_scale: float = 1.0,
    ) -> None:
        self.settings = settings
        self.cache = cache
        self.store = store
        self.limiter = Limiter(self.effective_rate_limit())
        self.circuit = CircuitBreaker(settings.circuit_failures, settings.circuit_cooldown_seconds)
        self.http = ProviderHTTP(
            client, self.allowed_base_urls(), self.limiter, wait_scale=wait_scale
        )
        self.tlp = self._override("tlp", TLP.parse) or self.default_tlp
        self.timeout = self._override("timeout_seconds", float) or (
            self.timeout_seconds or settings.provider_timeout_seconds
        )
        self.ttl = self._override("cache_ttl", parse_duration) or self.cache_ttl
        self.last_call: LastCall | None = None
        """The last real call to the source; see `LastCall`."""

    def _override[T](self, key: str, convert: Callable[[str], T]) -> T | None:
        raw = self.settings.provider_override(self.name, key)
        if raw is None:
            return None
        try:
            value: T = convert(raw)
        except ValueError:
            log.warning("ignoring invalid RAVN_%s_%s", self.name.upper(), key.upper())
            return None
        return value

    # --- for subclasses

    def allowed_base_urls(self) -> Sequence[str]:
        return self.base_urls

    def effective_rate_limit(self) -> RateLimit:
        return self.rate_limit

    def credential_env(self) -> str | None:
        """The environment variable that enables this provider, if any."""
        return None if self.credential_attr is None else _env_name(self.credential_attr)

    @classmethod
    def missing_settings_for(cls, settings: Settings) -> list[str]:
        """Settings this provider needs and does not have, as RAVN_* names.

        A `free_tier` credential is never required: the source answers without it, at a
        lower quota.
        """
        needed = list(cls.required_settings)
        if cls.credential_attr is not None and not cls.free_tier:
            needed.insert(0, cls.credential_attr)
        return [
            _env_name(attr)
            for attr in needed
            if attr is not None and getattr(settings, attr) is None
        ]

    def missing_settings(self) -> list[str]:
        return self.missing_settings_for(self.settings)

    def is_configured(self) -> bool:
        """Credential-only check. Providers with other needs (a store, a URL) override."""
        return not self.missing_settings()

    def unconfigured_reason(self) -> str:
        """Why the engine skipped this provider, naming the variable to set."""
        missing = self.missing_settings()
        return f"not configured: set {', '.join(missing)}" if missing else "not configured"

    @abstractmethod
    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding: ...

    async def submit(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        raise NotImplementedError

    async def aclose(self) -> None:  # noqa: B027 - optional hook, empty by default
        """Release provider-owned resources (e.g. a client with custom TLS settings)."""

    # --- vendor SDKs (ADR-0003)

    async def sdk_call[T](self, call: Callable[..., T], *args: Any, **kwargs: Any) -> T:
        """Run a synchronous SDK call in a worker thread, under our rate limit.

        An SDK brings its own HTTP stack, so it cannot go through `ProviderHTTP`: the
        request is not checked against `base_urls`. The limiter still applies here, and the
        timeout and circuit breaker around `lookup` cover the wait.
        """
        await self.limiter.acquire()
        return await asyncio.to_thread(call, *args, **kwargs)

    async def sdk_await[T](self, call: Callable[..., Awaitable[T]], *args: Any, **kwargs: Any) -> T:
        """Await an asynchronous SDK call, under our rate limit."""
        await self.limiter.acquire()
        return await call(*args, **kwargs)

    # --- called by the engine

    def supports(self, ioc_type: IoCType) -> bool:
        return ioc_type in self.ioc_types

    async def run(
        self, ioc: IoC, params: Mapping[str, Any], *, use_cache: bool = True
    ) -> list[Finding]:
        """Findings for the engine. Most providers return one; some split by TLP."""
        return [await self.run_lookup(ioc, params, use_cache=use_cache)]

    async def run_submit(self, ioc: IoC, params: Mapping[str, Any]) -> list[Finding]:
        """The engine's entry point for a scan pass.

        Submitting changes something at the source, so nothing is cached and every call goes
        out: two scans of the same URL are two scans (ADR-0010).
        """
        if not self.supports_submit:
            return [
                self.skipped(
                    ioc, "this source cannot be asked for a new scan", type=ErrorType.UNSUPPORTED
                )
            ]
        if not self.is_configured():
            return [self.skipped(ioc, self.unconfigured_reason())]
        if not self.circuit.allow():
            return [self.error(ioc, "paused after repeated failures", type=ErrorType.CIRCUIT_OPEN)]
        started = time.monotonic()
        finding = await self._guarded(ioc, params, submit=True)
        self._record_call(finding, started)
        return [finding]

    async def run_lookup(
        self, ioc: IoC, params: Mapping[str, Any], *, use_cache: bool = True
    ) -> Finding:
        if not self.is_configured():
            return self.skipped(ioc, self.unconfigured_reason())
        key = Cache.key(self.name, ioc, params) if self.cache and use_cache else None
        if self.cache and key:
            cached = await self.cache.get(key)
            if cached is not None:
                return cached.model_copy(update={"cached": True})
        if not self.circuit.allow():
            return self.error(ioc, "paused after repeated failures", type=ErrorType.CIRCUIT_OPEN)

        started = time.monotonic()
        finding = await self._guarded(ioc, params)
        self._record_call(finding, started)
        if self.cache and key and finding.status in ("ok", "not_found"):
            await self.cache.set(key, finding, self.ttl)
        return finding

    def _record_call(self, finding: Finding, started: float) -> None:
        """Bookkeeping both passes share: last call, metric and log line."""
        duration_ms = round((time.monotonic() - started) * 1000)
        self.last_call = LastCall(status=finding.status, duration_ms=duration_ms, at=utcnow())
        PROVIDER_CALLS.labels(provider=self.name, status=finding.status).inc()
        log.info(
            "provider call",
            extra={
                "provider": self.name,
                "status": finding.status,
                "duration_ms": duration_ms,
            },
        )

    async def _guarded(
        self, ioc: IoC, params: Mapping[str, Any], *, submit: bool = False
    ) -> Finding:
        try:
            async with asyncio.timeout(self.timeout):
                finding = await (self.submit(ioc, params) if submit else self.lookup(ioc, params))
        except TimeoutError, httpx.TimeoutException:
            self.circuit.record_failure()
            return self.timeout_finding(ioc)
        except QuotaExhaustedError:
            return self.error(ioc, "daily quota used up", type=ErrorType.QUOTA)
        except httpx.HTTPStatusError as exc:
            self.circuit.record_failure()
            code = exc.response.status_code
            log.warning("provider HTTP error", extra={"provider": self.name, "http_status": code})
            message = _STATUS_MESSAGES.get(code) or (
                "the source had an internal error"
                if code >= 500
                else "unexpected response from the source"
            )
            return self.error(ioc, message, type=ErrorType.HTTP, code=code)
        except UnsafeURLError as exc:
            log.error(
                "blocked request outside the provider allowlist",
                extra={"provider": self.name, "url": str(exc)},
            )
            return self.error(ioc, "blocked an unsafe request", type=ErrorType.UNSAFE_REQUEST)
        except ProviderError as exc:
            self.circuit.record_failure()
            log.warning(
                "provider reported a failure",
                extra={"provider": self.name, "reason": str(exc)},
            )
            return self.error(ioc, str(exc), type=ErrorType.PROVIDER)
        except httpx.HTTPError:
            self.circuit.record_failure()
            return self.error(ioc, "could not reach the source", type=ErrorType.UNREACHABLE)
        except ValueError, KeyError, TypeError, IndexError:
            self.circuit.record_failure()
            log.warning(
                "could not parse provider response", extra={"provider": self.name}, exc_info=True
            )
            return self.error(ioc, "unexpected response from the source", type=ErrorType.PARSE)
        except Exception:
            log.exception("provider failed", extra={"provider": self.name})
            return self.error(ioc, "internal error", type=ErrorType.INTERNAL)
        self.circuit.record_success()
        return finding

    # --- helpers for building findings

    def finding(
        self,
        ioc: IoC,
        *,
        verdict: Verdict = Verdict.UNKNOWN,
        score: int | None = None,
        facts: Iterable[Fact] = (),
        tags: Iterable[str] = (),
        links: Iterable[str] = (),
        raw: Mapping[str, Any] | None = None,
        tlp: TLP | None = None,
        status: FindingStatus = "ok",
    ) -> Finding:
        clean_tags = [str(t)[:MAX_TAG_LENGTH] for t in tags if str(t).strip()][:MAX_TAGS]
        return Finding(
            provider=self.name,
            provider_name=self.display_name,
            ioc=ioc,
            status=status,
            verdict=verdict,
            score=None if score is None else max(0, min(100, score)),
            facts=[f for f in facts if f.value],
            tags=clean_tags,
            links=[link for link in links if link.startswith("https://")],
            tlp=tlp or self.tlp,
            raw=dict(raw or {}),
            fetched_at=utcnow(),
        )

    def not_found(self, ioc: IoC, *, raw: Mapping[str, Any] | None = None) -> Finding:
        return self.finding(ioc, status="not_found", raw=raw)

    def error(
        self,
        ioc: IoC,
        message: str,
        *,
        type: ErrorType = ErrorType.PROVIDER,
        code: int | None = None,
    ) -> Finding:
        """An error finding with the standard error definition (ADR-0013)."""

        finding = self.finding(ioc, status="error")
        return finding.model_copy(
            update={"error": ErrorInfo(code=code, type=type, message=message)}
        )

    def skipped(
        self, ioc: IoC, message: str, *, type: ErrorType = ErrorType.NOT_CONFIGURED
    ) -> Finding:
        finding = self.finding(ioc, status="skipped")
        return finding.model_copy(update={"error": ErrorInfo(type=type, message=message)})

    def timeout_finding(self, ioc: IoC) -> Finding:
        finding = self.finding(ioc, status="timeout")
        return finding.model_copy(
            update={"error": ErrorInfo(type=ErrorType.TIMEOUT, message="no answer in time")}
        )

    @staticmethod
    def secret(value: Any) -> str:
        """The plain value of a SecretStr setting (call only after `is_configured()`)."""
        if value is None:
            raise ValueError("secret is not configured")
        return str(value.get_secret_value())


def fact(label: str, value: object | None) -> Fact:
    """A fact; empty values are dropped by `BaseProvider.finding`."""
    text = "" if value is None else str(value)
    return Fact(label=label, value=text)


def flag(label: str, value: bool) -> Fact:
    """A yes/no fact."""
    return Fact(label=label, value="yes" if value else "no")


class DatasetProvider(BaseProvider):
    """A provider backed by a downloaded list that is refreshed periodically."""

    refresh_interval: ClassVar[timedelta] = timedelta(hours=1)
    cache_ttl: ClassVar[timedelta] = timedelta(0)  # local lookups: nothing to cache

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._loaded_at: float | None = None
        self._load_lock = asyncio.Lock()

    @abstractmethod
    async def load(self) -> None:
        """Download and parse the dataset into memory."""

    @abstractmethod
    async def lookup_loaded(self, ioc: IoC, params: Mapping[str, Any]) -> Finding: ...

    def _fresh(self) -> bool:
        return (
            self._loaded_at is not None
            and time.monotonic() - self._loaded_at < self.refresh_interval.total_seconds()
        )

    async def ensure_loaded(self) -> None:
        if self._fresh():
            return
        async with self._load_lock:
            if self._fresh():
                return
            try:
                await self.load()
            except Exception:
                if self._loaded_at is None:
                    raise
                log.warning(
                    "dataset refresh failed; keeping the previous copy",
                    extra={"provider": self.name},
                    exc_info=True,
                )
            self._loaded_at = time.monotonic()

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        await self.ensure_loaded()
        return await self.lookup_loaded(ioc, params)
