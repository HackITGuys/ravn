"""urlscan.io: search existing scans of a URL, domain or IP address, and ask for a new one.

API docs: https://docs.urlscan.io/apis/urlscan-openapi/scanning
Mode:     lookup (search) and submit (a new scan, `private` unless the operator says
          otherwise). **A scan discloses the URL to urlscan**: urlscan fetches it from its
          own network, records it, and keeps the result as long as its retention policy
          says, so it is a submission and never part of a lookup.
Client:   httpx. Searching works without a key; a key raises the quota, and a scan needs one.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import timedelta
from typing import Any, ClassVar

from pydantic import BaseModel, ConfigDict

from ravn.core.models import ErrorType, Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, ProviderError, fact

API_URL = "https://urlscan.io/api/v1/"
SEARCH_URL = f"{API_URL}search/"
SCAN_URL = f"{API_URL}scan"
RESULT_UI = "https://urlscan.io/result/"


class _Submission(BaseModel):
    """What urlscan answers to a scan request. Source data: untrusted."""

    model_config = ConfigDict(extra="ignore")

    uuid: str = ""
    """The scan ID, used to build the result link."""
    visibility: str | None = None
    url: str | None = None
    country: str | None = None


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
    about: ClassVar[str] = "returns existing urlscan.io scan reports for the URL"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset(
        {IoCType.URL, IoCType.DOMAIN, IoCType.IPV4, IoCType.IPV6}
    )
    default_tlp: ClassVar[TLP] = TLP.GREEN
    rate_limit: ClassVar[RateLimit] = RateLimit(per_minute=60)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=2)
    base_urls: ClassVar[tuple[str, ...]] = (API_URL,)
    credential_attr: ClassVar[str] = "urlscan_api_key"
    free_tier: ClassVar[bool] = True
    supports_submit: ClassVar[bool] = True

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

    async def submit(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        """Ask urlscan to scan this URL: it fetches the URL from its own network.

        The visibility comes from `RAVN_URLSCAN_DEFAULT_VISIBILITY` (`private` unless an
        operator changes it), so the result is not listed for other accounts by default.
        The scan runs asynchronously at urlscan: the answer is an ID, not a verdict.
        """
        if ioc.type is not IoCType.URL:
            # Search accepts domains and addresses; a scan only accepts a URL.
            return self.skipped(ioc, "urlscan can only scan a URL", type=ErrorType.UNSUPPORTED)
        api_key = self.settings.urlscan_api_key
        if api_key is None:
            # A key is not needed for search, so the source is configured without one.
            raise ProviderError("a new scan needs an API key: set RAVN_URLSCAN_API_KEY")
        visibility = self.settings.urlscan_default_visibility
        response = await self.http.post(
            SCAN_URL,
            json={"url": ioc.value, "visibility": visibility},
            headers={"Accept": "application/json", "API-Key": self.secret(api_key)},
        )
        response.raise_for_status()
        submission = _Submission.model_validate(response.json())
        scan_id = submission.uuid
        return self.finding(
            ioc,
            verdict=Verdict.UNKNOWN,  # a queued scan says nothing about the URL yet
            facts=[
                fact("Submitted URL", submission.url),
                fact("Visibility", submission.visibility or visibility),
                fact("Scan country", submission.country),
                fact("Scan ID", scan_id),
            ],
            links=[f"{RESULT_UI}{scan_id}/"] if scan_id.replace("-", "").isalnum() else [],
            raw=submission.model_dump(),
        )
