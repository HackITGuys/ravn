"""Per-provider rate limits, daily quotas and circuit breakers (FR-ENG-09)."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from typing import Literal

from aiolimiter import AsyncLimiter


@dataclass(frozen=True)
class RateLimit:
    """Documented limits of a source. `windows` holds extra (requests, seconds) pairs."""

    per_second: float | None = None
    per_minute: float | None = None
    per_hour: float | None = None
    per_day: int | None = None
    windows: tuple[tuple[float, float], ...] = field(default=())

    def all_windows(self) -> list[tuple[float, float]]:
        out = list(self.windows)
        for amount, seconds in (
            (self.per_second, 1.0),
            (self.per_minute, 60.0),
            (self.per_hour, 3600.0),
        ):
            if amount:
                out.append((amount, seconds))
        return out


class QuotaExhaustedError(Exception):
    """The provider's daily quota is used up; the call is not made."""


class Limiter:
    def __init__(self, limit: RateLimit) -> None:
        self._limiters = [AsyncLimiter(amount, seconds) for amount, seconds in limit.all_windows()]
        self._per_day = limit.per_day
        self._day: date = datetime.now(UTC).date()
        self._used_today = 0

    async def acquire(self) -> None:
        today = datetime.now(UTC).date()
        if today != self._day:
            self._day, self._used_today = today, 0
        if self._per_day is not None and self._used_today >= self._per_day:
            raise QuotaExhaustedError
        for limiter in self._limiters:
            await limiter.acquire()
        self._used_today += 1

    @property
    def remaining_today(self) -> int | None:
        if self._per_day is None:
            return None
        return max(0, self._per_day - self._used_today)


CircuitState = Literal["closed", "open", "half-open"]


class CircuitBreaker:
    """Opens after `failures` consecutive failures; lets one call through after `cooldown`."""

    def __init__(
        self, failures: int, cooldown: float, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._threshold = failures
        self._cooldown = cooldown
        self._clock = clock
        self._failures = 0
        self._open_until: float | None = None

    def allow(self) -> bool:
        return self._open_until is None or self._clock() >= self._open_until

    def record_success(self) -> None:
        self._failures = 0
        self._open_until = None

    def record_failure(self) -> None:
        self._failures += 1
        if self._failures >= self._threshold:
            self._open_until = self._clock() + self._cooldown

    @property
    def state(self) -> CircuitState:
        if self._open_until is None:
            return "closed"
        return "open" if self._clock() < self._open_until else "half-open"
