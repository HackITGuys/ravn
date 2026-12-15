"""AbuseIPDB: abuse confidence score and report history for an IP address.

API docs: https://docs.abuseipdb.com
Mode:     lookup (report = phase 3)
Client:   httpx
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import timedelta
from typing import Any, ClassVar
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict

from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, fact

BASE_URL = "https://api.abuseipdb.com/api/v2/"
UI_URL = "https://www.abuseipdb.com/check/"
MALICIOUS_AT = 75
SUSPICIOUS_AT = 25


class _Data(BaseModel):
    model_config = ConfigDict(extra="ignore")

    abuseConfidenceScore: int
    totalReports: int = 0
    numDistinctUsers: int = 0
    lastReportedAt: str | None = None
    isWhitelisted: bool | None = None
    countryCode: str | None = None
    usageType: str | None = None
    isp: str | None = None
    domain: str | None = None


class _Response(BaseModel):
    data: _Data


class AbuseIPDBProvider(BaseProvider):
    """Crowd-sourced abuse reports for IP addresses."""

    name: ClassVar[str] = "abuseipdb"
    display_name: ClassVar[str] = "AbuseIPDB"
    about: ClassVar[str] = "looks the IP up in the AbuseIPDB abuse-report database"
    score_meaning: ClassVar[str] = "score is the abuse confidence percentage, 0-100"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4, IoCType.IPV6})
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    rate_limit: ClassVar[RateLimit] = RateLimit(per_day=1_000)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=6)
    base_urls: ClassVar[tuple[str, ...]] = (BASE_URL,)

    credential_attr: ClassVar[str] = "abuseipdb_api_key"

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        max_age = min(365, max(1, int(params.get("max_age_days", 90))))
        response = await self.http.get(
            f"{BASE_URL}check",
            params={"ipAddress": ioc.value, "maxAgeInDays": max_age},
            headers={
                "Key": self.secret(self.settings.abuseipdb_api_key),
                "Accept": "application/json",
            },
        )
        response.raise_for_status()
        data = _Response.model_validate(response.json()).data
        return self.finding(
            ioc,
            verdict=_verdict(data),
            score=data.abuseConfidenceScore,
            facts=[
                fact("Confidence score", f"{data.abuseConfidenceScore} %"),
                fact("Reports", data.totalReports),
                fact("Distinct reporters", data.numDistinctUsers),
                fact("Last reported", data.lastReportedAt),
                fact("ISP", data.isp),
                fact("Usage type", data.usageType),
                fact("Country", data.countryCode),
            ],
            links=[f"{UI_URL}{quote(ioc.value, safe='')}"],
            raw=response.json(),
        )


def _verdict(data: _Data) -> Verdict:
    if data.abuseConfidenceScore >= MALICIOUS_AT:
        return Verdict.MALICIOUS
    if data.abuseConfidenceScore >= SUSPICIOUS_AT:
        return Verdict.SUSPICIOUS
    if data.isWhitelisted:
        return Verdict.HARMLESS
    return Verdict.UNKNOWN  # few or no reports is not evidence of being harmless
