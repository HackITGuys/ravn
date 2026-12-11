"""urlscan.io: search existing scans of a URL, domain or IP address.

API docs: https://docs.urlscan.io/apis/urlscan-openapi/generic
Mode:     lookup (search). New scans (submit, private by default) are phase 2.
Client:   httpx. Searching works without a key; a key raises the quota.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import timedelta
from typing import Any, ClassVar

from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, fact

SEARCH_URL = "https://urlscan.io/api/v1/search/"
RESULT_UI = "https://urlscan.io/result/"


def _query(ioc: IoC) -> str:
    escaped = ioc.value.replace("\\", "\\\\").replace('"', '\\"')
    match ioc.type:
        case IoCType.URL:
            return f'page.url:"{escaped}"'
        case IoCType.DOMAIN:
            return f'domain:"{escaped}"'
        case _:
            return f'ip:"{escaped}"'


class URLscanProvider(BaseProvider):
    name: ClassVar[str] = "urlscan"
    display_name: ClassVar[str] = "urlscan.io"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset(
        {IoCType.URL, IoCType.DOMAIN, IoCType.IPV4, IoCType.IPV6}
    )
    default_tlp: ClassVar[TLP] = TLP.GREEN
    rate_limit: ClassVar[RateLimit] = RateLimit(per_minute=60)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=2)
    base_urls: ClassVar[tuple[str, ...]] = (SEARCH_URL,)
    credential_attr: ClassVar[str] = "urlscan_api_key"
    free_tier: ClassVar[bool] = True

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        headers = {"Accept": "application/json"}
        if self.settings.urlscan_api_key is not None:
            headers["API-Key"] = self.secret(self.settings.urlscan_api_key)
        response = await self.http.get(
            SEARCH_URL, params={"q": _query(ioc), "size": 10}, headers=headers
        )
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        results: list[dict[str, Any]] = data.get("results") or []
        if not results:
            return self.not_found(ioc, raw=data)
        latest = results[0]
        task = latest.get("task") or {}
        page = latest.get("page") or {}
        flagged = any((r.get("verdicts") or {}).get("malicious") for r in results)
        uuid = str(task.get("uuid") or latest.get("_id") or "")
        return self.finding(
            ioc,
            verdict=Verdict.SUSPICIOUS if flagged else Verdict.UNKNOWN,
            facts=[
                fact("Scans", data.get("total", len(results))),
                fact("Latest scan", task.get("time")),
                fact("Page IP", page.get("ip")),
                fact("Country", page.get("country")),
                fact("Server", page.get("server")),
            ],
            links=[f"{RESULT_UI}{uuid}/"] if uuid.replace("-", "").isalnum() else [],
            raw=data,
        )
