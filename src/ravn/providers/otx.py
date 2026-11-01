"""AlienVault OTX: community pulses that mention an indicator.

API docs: https://otx.alienvault.com/assets/static/external_api.html
Mode:     lookup
Client:   httpx
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import timedelta
from typing import Any, ClassVar
from urllib.parse import quote

from ravn.core.models import HASH_TYPES, Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.i18n import N_
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, fact

BASE_URL = "https://otx.alienvault.com/api/v1/indicators/"
UI_URL = "https://otx.alienvault.com/indicator/"

_SECTIONS = {
    IoCType.IPV4: "IPv4",
    IoCType.IPV6: "IPv6",
    IoCType.DOMAIN: "domain",
    IoCType.URL: "url",
    IoCType.CVE: "cve",
    **dict.fromkeys(HASH_TYPES, "file"),
}
_UI_SECTIONS = {
    "IPv4": "ip",
    "IPv6": "ip",
    "domain": "domain",
    "url": "url",
    "cve": "cve",
    "file": "file",
}


class OTXProvider(BaseProvider):
    name: ClassVar[str] = "otx"
    display_name: ClassVar[str] = "OTX"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset(_SECTIONS)
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    rate_limit: ClassVar[RateLimit] = RateLimit(per_minute=60)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=6)
    base_urls: ClassVar[tuple[str, ...]] = (BASE_URL,)

    def is_configured(self) -> bool:
        return self.settings.otx_api_key is not None

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        section = _SECTIONS[ioc.type]
        value = quote(ioc.value, safe="")  # URL values: encoding TODO verify against the API
        response = await self.http.get(
            f"{BASE_URL}{section}/{value}/general",
            headers={"X-OTX-API-KEY": self.secret(self.settings.otx_api_key)},
        )
        if response.status_code in (400, 404):
            return self.not_found(ioc)
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        pulse_info = data.get("pulse_info") or {}
        count = int(pulse_info.get("count") or 0)
        pulses: list[dict[str, Any]] = pulse_info.get("pulses") or []
        whitelisted = any(
            v.get("source") == "whitelist"
            for v in data.get("validation") or []
            if isinstance(v, dict)
        )
        if count == 0 and not whitelisted:
            return self.not_found(ioc, raw=data)
        # Pulses are community reports, not verdicts: at most "suspicious".
        verdict = Verdict.HARMLESS if whitelisted else Verdict.SUSPICIOUS
        tags = sorted({t for p in pulses for t in (p.get("tags") or [])})
        return self.finding(
            ioc,
            verdict=verdict,
            facts=[
                fact(N_("Pulses"), count),
                fact(N_("Latest pulses"), " · ".join(str(p.get("name")) for p in pulses[:3])),
            ],
            tags=tags,
            links=[f"{UI_URL}{_UI_SECTIONS[section]}/{value}"],
            raw=data,
        )
