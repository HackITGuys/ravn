"""VirusTotal: multi-engine verdicts for files, URLs, domains and IP addresses.

API docs: https://docs.virustotal.com/reference
Mode:     lookup. File upload (submit) is phase 2 and stays off unless
          RAVN_VIRUSTOTAL_ALLOW_UPLOAD=true.
Client:   httpx
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar
from urllib.parse import quote

from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.i18n import N_
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, fact

BASE_URL = "https://www.virustotal.com/api/v3/"
UI_URL = "https://www.virustotal.com/gui/"
MALICIOUS_AT = 3

_COLLECTIONS = {
    IoCType.MD5: ("files", "file"),
    IoCType.SHA1: ("files", "file"),
    IoCType.SHA256: ("files", "file"),
    IoCType.DOMAIN: ("domains", "domain"),
    IoCType.IPV4: ("ip_addresses", "ip-address"),
    IoCType.IPV6: ("ip_addresses", "ip-address"),
    IoCType.URL: ("urls", "url"),
}


def url_id(url: str) -> str:
    """VirusTotal's identifier for a URL: unpadded URL-safe base64."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


class VirusTotalProvider(BaseProvider):
    name: ClassVar[str] = "virustotal"
    display_name: ClassVar[str] = "VirusTotal"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset(_COLLECTIONS)
    default_tlp: ClassVar[TLP] = TLP.GREEN  # terms of service restrict redistribution
    rate_limit: ClassVar[RateLimit] = RateLimit(per_minute=4, per_day=500)  # public API
    cache_ttl: ClassVar[timedelta] = timedelta(hours=6)
    base_urls: ClassVar[tuple[str, ...]] = (BASE_URL,)

    def is_configured(self) -> bool:
        return self.settings.virustotal_api_key is not None

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        collection, ui = _COLLECTIONS[ioc.type]
        object_id = url_id(ioc.value) if ioc.type is IoCType.URL else ioc.value
        response = await self.http.get(
            f"{BASE_URL}{collection}/{quote(object_id, safe='')}",
            headers={"x-apikey": self.secret(self.settings.virustotal_api_key)},
        )
        if response.status_code == 404:
            return self.not_found(ioc)
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        attributes: dict[str, Any] = data["data"]["attributes"]
        stats: dict[str, int] = attributes.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        engines = sum(int(v) for v in stats.values()) or None
        if malicious >= MALICIOUS_AT:
            verdict = Verdict.MALICIOUS
        elif malicious or suspicious:
            verdict = Verdict.SUSPICIOUS
        elif harmless and ioc.type not in (IoCType.MD5, IoCType.SHA1, IoCType.SHA256):
            verdict = Verdict.HARMLESS
        else:
            verdict = Verdict.UNKNOWN
        threat = (attributes.get("popular_threat_classification") or {}).get(
            "suggested_threat_label"
        )
        analysed = attributes.get("last_analysis_date")
        return self.finding(
            ioc,
            verdict=verdict,
            score=round(100 * malicious / engines) if engines else None,
            facts=[
                fact(N_("Detections"), f"{malicious}/{engines}" if engines else None),
                fact(N_("Suspicious"), suspicious or None),
                fact(N_("Threat label"), threat),
                fact(N_("Type"), attributes.get("type_description")),
                fact(N_("Name"), attributes.get("meaningful_name")),
                fact(N_("Reputation"), attributes.get("reputation")),
                fact(N_("Network owner"), attributes.get("as_owner")),
                fact(N_("Last analysis"), _date(analysed)),
            ],
            tags=attributes.get("tags") or [],
            links=[f"{UI_URL}{ui}/{quote(object_id, safe='')}"],
            raw=data,
        )


def _date(epoch: object) -> str | None:
    if isinstance(epoch, int | float):
        return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%d")
    return None
