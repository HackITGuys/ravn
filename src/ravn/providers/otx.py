"""AlienVault OTX: community pulses that mention an indicator.

API docs: https://otx.alienvault.com/assets/static/external_api.html
Mode:     lookup
Client:   OTXv2, AlienVault's official SDK. It is synchronous, so it runs in a worker
          thread (ADR-0003); its own retry adapter handles 429/5xx with a backoff.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import timedelta
from typing import Any, ClassVar
from urllib.parse import quote

from OTXv2 import BadRequest, IndicatorTypes, InvalidAPIKey, NotFound, OTXv2, RetryError

from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, ProviderError, fact

UI_URL = "https://otx.alienvault.com/indicator/"

# The SDK owns the API path of each indicator type; the UI section is ours.
_INDICATORS = {
    IoCType.IPV4: IndicatorTypes.IPv4,
    IoCType.IPV6: IndicatorTypes.IPv6,
    IoCType.DOMAIN: IndicatorTypes.DOMAIN,
    IoCType.URL: IndicatorTypes.URL,
    IoCType.CVE: IndicatorTypes.CVE,
    IoCType.MD5: IndicatorTypes.FILE_HASH_MD5,
    IoCType.SHA1: IndicatorTypes.FILE_HASH_SHA1,
    IoCType.SHA256: IndicatorTypes.FILE_HASH_SHA256,
}
_UI_SECTIONS = {
    IoCType.IPV4: "ip",
    IoCType.IPV6: "ip",
    IoCType.DOMAIN: "domain",
    IoCType.URL: "url",
    IoCType.CVE: "cve",
    IoCType.MD5: "file",
    IoCType.SHA1: "file",
    IoCType.SHA256: "file",
}


class OTXProvider(BaseProvider):
    name: ClassVar[str] = "otx"
    display_name: ClassVar[str] = "OTX"
    about: ClassVar[str] = (
        "looks the indicator up in AlienVault OTX pulses, community-submitted threat reports"
    )
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset(_INDICATORS)
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    rate_limit: ClassVar[RateLimit] = RateLimit(per_minute=60)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=6)

    credential_attr: ClassVar[str] = "otx_api_key"
    base_urls: ClassVar[tuple[str, ...]] = ("https://otx.alienvault.com/api/v1/",)
    """Only for the reachability check: the SDK owns the request path (ravn/health.py)."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._sdk: OTXv2 | None = None

    @property
    def sdk(self) -> OTXv2:
        """The SDK client. It is built on first use so that a disabled source allocates nothing."""
        if self._sdk is None:
            self._sdk = OTXv2(self.secret(self.settings.otx_api_key), user_agent="ravn")
        return self._sdk

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        indicator = _INDICATORS[ioc.type]
        try:
            data: dict[str, Any] = await self.sdk_call(
                self.sdk.get_indicator_details_by_section, indicator, ioc.value, "general"
            )
        except NotFound, BadRequest:
            return self.not_found(ioc)
        except InvalidAPIKey as exc:
            raise ProviderError("authentication failed (check the API key)") from exc
        except RetryError as exc:
            raise ProviderError("could not reach the source") from exc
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
        value = quote(ioc.value, safe="")
        return self.finding(
            ioc,
            verdict=verdict,
            facts=[
                fact("Pulses", count),
                fact("Latest pulses", " · ".join(str(p.get("name")) for p in pulses[:3])),
            ],
            tags=tags,
            links=[f"{UI_URL}{_UI_SECTIONS[ioc.type]}/{value}"],
            raw=data,
        )
