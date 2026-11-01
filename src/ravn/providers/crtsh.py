"""crt.sh: certificates and subdomains seen in Certificate Transparency logs.

API docs: https://crt.sh/ (JSON output via `output=json`)
Mode:     lookup
Client:   httpx. crt.sh is often slow: longer timeout, long cache.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
from datetime import timedelta
from typing import Any, ClassVar
from urllib.parse import quote

from ravn.core.models import Finding, IoC, IoCType
from ravn.core.ratelimit import RateLimit
from ravn.i18n import N_
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, fact

BASE_URL = "https://crt.sh/"


class CrtShProvider(BaseProvider):
    name: ClassVar[str] = "crtsh"
    display_name: ClassVar[str] = "crt.sh"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.DOMAIN})
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    rate_limit: ClassVar[RateLimit] = RateLimit(per_minute=10)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=24)
    timeout_seconds: ClassVar[float | None] = 25.0
    base_urls: ClassVar[tuple[str, ...]] = (BASE_URL,)

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        response = await self.http.get(
            BASE_URL,
            params={"q": f"%.{ioc.value}", "output": "json", "exclude": "expired"},
            headers={"Accept": "application/json"},
        )
        response.raise_for_status()
        certificates: list[dict[str, Any]] = response.json() if response.content else []
        if not certificates:
            return self.not_found(ioc)
        names: set[str] = set()
        for cert in certificates:
            for name in str(cert.get("name_value", "")).splitlines():
                name = name.strip().lower().removeprefix("*.")
                if name.endswith(ioc.value):
                    names.add(name)
        issuers = Counter(_issuer(str(c.get("issuer_name", ""))) for c in certificates)
        newest = max((str(c.get("not_before", "")) for c in certificates), default="")
        return self.finding(
            ioc,
            facts=[
                fact(N_("Valid certificates"), len(certificates)),
                fact(N_("Names"), len(names)),
                fact(N_("Examples"), ", ".join(sorted(names)[:10])),
                fact(N_("Newest certificate"), newest[:10] or None),
                fact(N_("Issuers"), ", ".join(name for name, _ in issuers.most_common(3))),
            ],
            links=[f"{BASE_URL}?q={quote('%.' + ioc.value, safe='')}"],
            raw={"certificates": len(certificates), "names": sorted(names)[:500]},
        )


def _issuer(issuer_name: str) -> str:
    for part in issuer_name.split(","):
        key, _, value = part.strip().partition("=")
        if key == "O":
            return value.strip('"')
    return issuer_name[:60]
