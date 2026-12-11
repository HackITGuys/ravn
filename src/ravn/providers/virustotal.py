"""VirusTotal: multi-engine verdicts for files, URLs, domains and IP addresses.

API docs: https://docs.virustotal.com/reference
Mode:     lookup. File upload (submit) is phase 2 and stays off unless
          RAVN_VIRUSTOTAL_ALLOW_UPLOAD=true.
Client:   vt-py, VirusTotal's official SDK (Apache-2.0). It is asynchronous, so it runs on
          the event loop; Ravn's rate limiter still gates every call.
"""

from __future__ import annotations

import base64
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar
from urllib.parse import quote

import vt

from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, ProviderError, fact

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

_UNAUTHENTICATED = frozenset(
    {"UnauthorizedError", "AuthenticationRequiredError", "WrongCredentialsError"}
)
_THROTTLED = frozenset({"QuotaExceededError", "TooManyRequestsError"})


def url_id(url: str) -> str:
    """VirusTotal's identifier for a URL: unpadded URL-safe base64."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _message(code: str) -> str:
    """Turn a VirusTotal error code into something an operator can act on."""
    if code in _UNAUTHENTICATED:
        return "authentication failed (check the API key)"
    if code in _THROTTLED:
        return "rate limited by the source"
    if code == "ServerError":
        return "the source had an internal error"
    return "unexpected response from the source"


class VirusTotalProvider(BaseProvider):
    name: ClassVar[str] = "virustotal"
    display_name: ClassVar[str] = "VirusTotal"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset(_COLLECTIONS)
    default_tlp: ClassVar[TLP] = TLP.GREEN  # terms of service restrict redistribution
    rate_limit: ClassVar[RateLimit] = RateLimit(per_minute=4, per_day=500)  # public API
    cache_ttl: ClassVar[timedelta] = timedelta(hours=6)
    credential_attr: ClassVar[str] = "virustotal_api_key"
    base_urls: ClassVar[tuple[str, ...]] = ("https://www.virustotal.com/api/v3/",)
    """Only for the reachability check: the SDK owns the request path (ravn/health.py)."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._sdk: vt.Client | None = None

    @property
    def sdk(self) -> vt.Client:
        """The SDK client. It is built on first use so that a disabled source allocates nothing."""
        if self._sdk is None:
            self._sdk = vt.Client(
                self.secret(self.settings.virustotal_api_key),
                agent="ravn",
                timeout=max(1, round(self.timeout)),
            )
        return self._sdk

    async def aclose(self) -> None:
        if self._sdk is not None:
            await self._sdk.close_async()

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        collection, ui = _COLLECTIONS[ioc.type]
        object_id = url_id(ioc.value) if ioc.type is IoCType.URL else ioc.value
        path = f"/{collection}/{quote(object_id, safe='')}"
        try:
            obj = await self.sdk_await(self.sdk.get_object_async, path)
        except vt.error.APIError as exc:
            if exc.code == "NotFoundError":
                return self.not_found(ioc)
            raise ProviderError(_message(exc.code)) from exc
        data: dict[str, Any] = obj.to_dict()
        attributes: dict[str, Any] = data.get("attributes") or {}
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
                fact("Detections", f"{malicious}/{engines}" if engines else None),
                fact("Suspicious", suspicious or None),
                fact("Threat label", threat),
                fact("Type", attributes.get("type_description")),
                fact("Name", attributes.get("meaningful_name")),
                fact("Reputation", attributes.get("reputation")),
                fact("Network owner", attributes.get("as_owner")),
                fact("Last analysis", _date(analysed)),
            ],
            tags=attributes.get("tags") or [],
            links=[f"{UI_URL}{ui}/{quote(object_id, safe='')}"],
            raw=data,
        )


def _date(epoch: object) -> str | None:
    if isinstance(epoch, int | float):
        return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%d")
    return None
