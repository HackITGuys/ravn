"""Shodan: open ports, services, tags and known vulnerabilities for an IP address.

API docs: https://developer.shodan.io/api
Mode:     lookup
Client:   httpx. The API takes the key as a query parameter; httpx logging is silenced
          (ravn.logging) and secrets are redacted, so it never reaches the logs.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import timedelta
from typing import Any, ClassVar
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict

from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.i18n import N_
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, fact

BASE_URL = "https://api.shodan.io/shodan/host/"
UI_URL = "https://www.shodan.io/host/"
SUSPICIOUS_TAGS = frozenset({"c2", "malware", "compromised"})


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


class ShodanProvider(BaseProvider):
    name: ClassVar[str] = "shodan"
    display_name: ClassVar[str] = "Shodan"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4})
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    rate_limit: ClassVar[RateLimit] = RateLimit(per_second=1)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=12)
    base_urls: ClassVar[tuple[str, ...]] = (BASE_URL,)

    def is_configured(self) -> bool:
        return self.settings.shodan_api_key is not None

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        response = await self.http.get(
            f"{BASE_URL}{quote(ioc.value, safe='')}",
            params={"key": self.secret(self.settings.shodan_api_key), "minify": "true"},
        )
        if response.status_code == 404:  # "No information available for that IP."
            return self.not_found(ioc)
        response.raise_for_status()
        host = _Host.model_validate(response.json())
        vulns = sorted(host.vulns) if isinstance(host.vulns, list) else sorted(host.vulns.keys())
        verdict = Verdict.SUSPICIOUS if SUSPICIOUS_TAGS & set(host.tags) else Verdict.UNKNOWN
        return self.finding(
            ioc,
            verdict=verdict,
            facts=[
                fact(N_("Open ports"), ", ".join(str(p) for p in sorted(host.ports)[:20])),
                fact(N_("Known vulnerabilities"), len(vulns) or None),
                fact(N_("Hostnames"), ", ".join(host.hostnames[:5])),
                fact(N_("Organisation"), host.org or host.isp),
                fact(N_("Operating system"), host.os),
                fact(N_("Country"), host.country_name),
                fact(N_("Last update"), host.last_update),
            ],
            tags=host.tags,
            links=[f"{UI_URL}{quote(ioc.value, safe='')}"],
            raw=response.json(),
        )
