"""ipinfo: network owner (ASN, organisation) and country for an IP address.

API docs: https://ipinfo.io/developers/lite-api · https://ipinfo.io/developers/max-api
Mode:     lookup
Client:   httpx. Only the `lite` tier is implemented; `max` is phase 2 (TODO).
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import timedelta
from typing import Any, ClassVar
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict

from ravn.core.models import Finding, IoC, IoCType
from ravn.core.ratelimit import RateLimit
from ravn.i18n import N_
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, fact

LITE_URL = "https://api.ipinfo.io/lite/"
UI_URL = "https://ipinfo.io/"


class _Lite(BaseModel):
    model_config = ConfigDict(extra="ignore")

    asn: str | None = None
    as_name: str | None = None
    as_domain: str | None = None
    country: str | None = None
    country_code: str | None = None
    continent: str | None = None
    bogon: bool = False


class IPinfoProvider(BaseProvider):
    name: ClassVar[str] = "ipinfo"
    display_name: ClassVar[str] = "ipinfo"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4, IoCType.IPV6})
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    rate_limit: ClassVar[RateLimit] = RateLimit(per_second=10)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=24)
    base_urls: ClassVar[tuple[str, ...]] = (LITE_URL,)

    def is_configured(self) -> bool:
        return self.settings.ipinfo_token is not None

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        if self.settings.ipinfo_tier != "lite":
            return self.error(ioc, N_("this tier is not supported yet"))
        response = await self.http.get(
            f"{LITE_URL}{quote(ioc.value, safe='')}",
            headers={
                "Authorization": f"Bearer {self.secret(self.settings.ipinfo_token)}",
                "Accept": "application/json",
            },
        )
        if response.status_code == 404:
            return self.not_found(ioc)
        response.raise_for_status()
        data = _Lite.model_validate(response.json())
        if data.bogon:
            return self.not_found(ioc, raw=response.json())
        return self.finding(
            ioc,
            facts=[
                fact(N_("ASN"), data.asn),
                fact(N_("Network owner"), data.as_name),
                fact(N_("Owner domain"), data.as_domain),
                fact(N_("Country"), data.country or data.country_code),
            ],
            links=[f"{UI_URL}{quote(ioc.value, safe='')}"],
            raw=response.json(),
        )
