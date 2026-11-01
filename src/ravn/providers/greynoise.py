"""GreyNoise Community: is this IP internet background noise or a known benign service?

API docs: https://docs.greynoise.io/
Mode:     lookup
Client:   httpx. The community endpoint works without a key; a free key raises the quota.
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
from ravn.providers.base import BaseProvider, fact, flag

BASE_URL = "https://api.greynoise.io/v3/community/"
UI_URL = "https://viz.greynoise.io/ip/"


class _Response(BaseModel):
    model_config = ConfigDict(extra="ignore")

    noise: bool = False
    riot: bool = False
    classification: str | None = None
    name: str | None = None
    last_seen: str | None = None


class GreyNoiseProvider(BaseProvider):
    name: ClassVar[str] = "greynoise"
    display_name: ClassVar[str] = "GreyNoise"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4})
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    rate_limit: ClassVar[RateLimit] = RateLimit(per_minute=10)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=12)
    base_urls: ClassVar[tuple[str, ...]] = (BASE_URL,)

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        headers = {"Accept": "application/json"}
        if self.settings.greynoise_api_key is not None:
            headers["key"] = self.secret(self.settings.greynoise_api_key)
        response = await self.http.get(f"{BASE_URL}{quote(ioc.value, safe='')}", headers=headers)
        if response.status_code == 404:  # "IP not observed scanning the internet"
            return self.not_found(ioc, raw=response.json())
        response.raise_for_status()
        data = _Response.model_validate(response.json())
        if data.classification == "malicious":
            verdict = Verdict.MALICIOUS
        elif data.classification == "benign" or data.riot:
            verdict = Verdict.HARMLESS
        else:
            verdict = Verdict.UNKNOWN
        return self.finding(
            ioc,
            verdict=verdict,
            facts=[
                fact(N_("Classification"), data.classification),
                flag(N_("Internet scanner"), data.noise),
                flag(N_("Known business service"), data.riot),
                fact(N_("Name"), data.name),
                fact(N_("Last seen"), data.last_seen),
            ],
            links=[f"{UI_URL}{quote(ioc.value, safe='')}"],
            raw=response.json(),
        )
