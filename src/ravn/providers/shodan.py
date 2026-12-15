"""Shodan: open ports, services, tags and known vulnerabilities for an IP address.

API docs: https://developer.shodan.io/api
Mode:     lookup
Client:   shodan, Shodan's official SDK (MIT), which is synchronous and therefore runs in a
          worker thread (ADR-0003). It keeps the API key in the query string; the SDK's own
          rate limiter is switched off, because Ravn has one.

The SDK raises `APIError` for every non-200 answer and does not keep the status code, so the
"not found" and "key rejected" cases are told apart by the API's message. Shodan has kept
those two messages stable for years; a change shows up as an error finding, not as a wrong
verdict.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import timedelta
from typing import Any, ClassVar
from urllib.parse import quote

import shodan
from pydantic import BaseModel, ConfigDict

from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, ProviderError, fact

UI_URL = "https://www.shodan.io/host/"
SUSPICIOUS_TAGS = frozenset({"c2", "malware", "compromised"})
NOT_FOUND_MESSAGE = "No information available"


class _Host(BaseModel):
    model_config = ConfigDict(extra="ignore")

    ports: list[int] = []
    hostnames: list[str] = []
    org: str | None = None
    isp: str | None = None
    os: str | None = None
    country_name: str | None = None
    tags: list[str] = []
    vulns: list[str] | dict[str, Any] = []
    last_update: str | None = None


def _message(text: str) -> str:
    """Turn a Shodan error message into something an operator can act on."""
    lowered = text.lower()
    if "api key" in lowered or "access denied" in lowered:
        return "authentication failed (check the API key)"
    if "rate limit" in lowered:
        return "rate limited by the source"
    if "unable to connect" in lowered:
        return "could not reach the source"
    return "unexpected response from the source"


class ShodanProvider(BaseProvider):
    name: ClassVar[str] = "shodan"
    display_name: ClassVar[str] = "Shodan"
    about: ClassVar[str] = "returns ports, services and CVEs for the IP from the Shodan scan DB"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4})
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    rate_limit: ClassVar[RateLimit] = RateLimit(per_second=1)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=12)

    credential_attr: ClassVar[str] = "shodan_api_key"
    base_urls: ClassVar[tuple[str, ...]] = ("https://api.shodan.io/",)
    """Only for the reachability check: the SDK owns the request path (ravn/health.py)."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._sdk: shodan.Shodan | None = None

    @property
    def sdk(self) -> shodan.Shodan:
        """The SDK client. It is built on first use so that a disabled source allocates nothing."""
        if self._sdk is None:
            self._sdk = shodan.Shodan(self.secret(self.settings.shodan_api_key))
            self._sdk.api_rate_limit = 0  # Ravn's limiter governs; do not sleep twice
        return self._sdk

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        try:
            # minify=False: the whole original response is stored; the output trims it (ADR-0017).
            payload: dict[str, Any] = await self.sdk_call(self.sdk.host, ioc.value, minify=False)
        except shodan.APIError as exc:
            if NOT_FOUND_MESSAGE in str(exc):
                return self.not_found(ioc)
            raise ProviderError(_message(str(exc))) from exc
        host = _Host.model_validate(payload)
        vulns = sorted(host.vulns) if isinstance(host.vulns, list) else sorted(host.vulns.keys())
        verdict = Verdict.SUSPICIOUS if SUSPICIOUS_TAGS & set(host.tags) else Verdict.UNKNOWN
        return self.finding(
            ioc,
            verdict=verdict,
            facts=[
                fact("Open ports", ", ".join(str(p) for p in sorted(host.ports)[:20])),
                fact("Known vulnerabilities", len(vulns) or None),
                fact("Hostnames", ", ".join(host.hostnames[:5])),
                fact("Organisation", host.org or host.isp),
                fact("Operating system", host.os),
                fact("Country", host.country_name),
                fact("Last update", host.last_update),
            ],
            tags=host.tags,
            links=[f"{UI_URL}{quote(ioc.value, safe='')}"],
            raw=payload,
        )
