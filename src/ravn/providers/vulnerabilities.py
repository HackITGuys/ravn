"""Vulnerability sources: NVD, VulnCheck KEV, FIRST EPSS and CISA KEV.

For CVEs the verdict means exploitation, not malice: MALICIOUS = known exploited,
SUSPICIOUS = exploitation likely. Renderers label it that way.

API docs: https://nvd.nist.gov/developers/vulnerabilities · https://docs.vulncheck.com/api/v3
          https://www.first.org/epss/api · https://www.cisa.gov/known-exploited-vulnerabilities-catalog
Client:   httpx
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import timedelta
from typing import Any, ClassVar
from urllib.parse import quote

from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, DatasetProvider, fact, flag

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
VULNCHECK_URL = "https://api.vulncheck.com/v3/index/vulncheck-kev"
EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_LIKELY = 0.5
DESCRIPTION_LENGTH = 300


class NVDProvider(BaseProvider):
    name: ClassVar[str] = "nvd"
    display_name: ClassVar[str] = "NVD"
    about: ClassVar[str] = "returns the CVE record from NVD: description, CVSS, products"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.CVE})
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    cache_ttl: ClassVar[timedelta] = timedelta(hours=12)
    base_urls: ClassVar[tuple[str, ...]] = (NVD_URL.rsplit("/", 1)[0] + "/",)
    credential_attr: ClassVar[str] = "nvd_api_key"
    free_tier: ClassVar[bool] = True

    def effective_rate_limit(self) -> RateLimit:
        # 5 requests per 30 s without a key, 50 per 30 s with one.
        return RateLimit(windows=((50 if self.settings.nvd_api_key else 5, 30.0),))

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        headers = {}
        if self.settings.nvd_api_key is not None:
            headers["apiKey"] = self.secret(self.settings.nvd_api_key)
        response = await self.http.get(NVD_URL, params={"cveId": ioc.value}, headers=headers)
        if response.status_code == 404:
            return self.not_found(ioc)
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        vulnerabilities = data.get("vulnerabilities") or []
        if not vulnerabilities:
            return self.not_found(ioc, raw=data)
        cve: dict[str, Any] = vulnerabilities[0]["cve"]
        score, severity, vector, version = _cvss(cve.get("metrics") or {})
        description = next(
            (d.get("value", "") for d in cve.get("descriptions") or [] if d.get("lang") == "en"),
            "",
        )
        cwes = sorted(
            {
                d.get("value")
                for w in cve.get("weaknesses") or []
                for d in w.get("description") or []
                if str(d.get("value", "")).startswith("CWE-")
            }
        )
        in_kev = bool(cve.get("cisaExploitAdd"))
        return self.finding(
            ioc,
            verdict=Verdict.MALICIOUS if in_kev else Verdict.UNKNOWN,
            facts=[
                fact("CVSS", f"{score} {severity} (v{version})" if score is not None else None),
                fact("Vector", vector),
                fact("Weakness", ", ".join(c for c in cwes if c)),
                fact("Published", str(cve.get("published", ""))[:10] or None),
                fact("Status", cve.get("vulnStatus")),
                fact("In CISA KEV since", cve.get("cisaExploitAdd")),
                fact("Description", _shorten(description)),
            ],
            links=[f"https://nvd.nist.gov/vuln/detail/{quote(ioc.value, safe='')}"],
            raw=data,
        )


def _cvss(metrics: Mapping[str, Any]) -> tuple[float | None, str | None, str | None, str]:
    for key, version in (
        ("cvssMetricV40", "4.0"),
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2"),
    ):
        entries = metrics.get(key) or []
        if entries:
            primary = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            data = primary.get("cvssData") or {}
            severity = data.get("baseSeverity") or primary.get("baseSeverity")
            return data.get("baseScore"), severity, data.get("vectorString"), version
    return None, None, None, ""


def _shorten(text: str) -> str:
    text = " ".join(text.split())
    return text if len(text) <= DESCRIPTION_LENGTH else text[: DESCRIPTION_LENGTH - 1] + "…"


class VulnCheckProvider(BaseProvider):
    """VulnCheck KEV. Endpoint and response fields: TODO verify against the API reference."""

    name: ClassVar[str] = "vulncheck"
    display_name: ClassVar[str] = "VulnCheck KEV"
    about: ClassVar[str] = (
        "checks the CVE against VulnCheck KEV, a catalog of known exploited vulnerabilities"
    )
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.CVE})
    default_tlp: ClassVar[TLP] = TLP.GREEN
    rate_limit: ClassVar[RateLimit] = RateLimit(per_minute=60)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=12)
    base_urls: ClassVar[tuple[str, ...]] = ("https://api.vulncheck.com/v3/index/",)

    credential_attr: ClassVar[str] = "vulncheck_api_key"

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        response = await self.http.get(
            VULNCHECK_URL,
            params={"cve": ioc.value},
            headers={
                "Authorization": f"Bearer {self.secret(self.settings.vulncheck_api_key)}",
                "Accept": "application/json",
            },
        )
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        entries: list[dict[str, Any]] = data.get("data") or []
        if not entries:
            return self.finding(ioc, facts=[flag("Known exploited", False)], raw=data)
        entry = entries[0]
        exploits = entry.get("vulncheck_xdb") or []
        reports = entry.get("vulncheck_reported_exploitation") or []
        return self.finding(
            ioc,
            verdict=Verdict.MALICIOUS,
            facts=[
                flag("Known exploited", True),
                fact("Ransomware use", entry.get("knownRansomwareCampaignUse")),
                fact("Public exploits", len(exploits) or None),
                fact("Exploitation reports", len(reports) or None),
                fact("Date added", str(entry.get("date_added", ""))[:10] or None),
            ],
            raw=data,
        )


class EPSSProvider(BaseProvider):
    name: ClassVar[str] = "epss"
    display_name: ClassVar[str] = "FIRST EPSS"
    about: ClassVar[str] = "returns the CVE EPSS exploitation probability (next 30 days)"
    score_meaning: ClassVar[str] = "score is the EPSS exploitation probability scaled to 0-100"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.CVE})
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    rate_limit: ClassVar[RateLimit] = RateLimit(per_minute=60)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=12)
    base_urls: ClassVar[tuple[str, ...]] = ("https://api.first.org/data/v1/",)

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        response = await self.http.get(EPSS_URL, params={"cve": ioc.value})
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        entries = data.get("data") or []
        if not entries:
            return self.not_found(ioc, raw=data)
        epss = float(entries[0]["epss"])
        percentile = float(entries[0].get("percentile") or 0)
        return self.finding(
            ioc,
            verdict=Verdict.SUSPICIOUS if epss >= EPSS_LIKELY else Verdict.UNKNOWN,
            score=round(epss * 100),
            facts=[
                fact("Exploitation probability (30 days)", f"{epss * 100:.1f} %"),
                fact("Percentile", f"{percentile * 100:.1f}"),
                fact("Date", entries[0].get("date")),
            ],
            raw=data,
        )


class CISAKEVProvider(DatasetProvider):
    name: ClassVar[str] = "cisa_kev"
    display_name: ClassVar[str] = "CISA KEV"
    about: ClassVar[str] = "checks the CVE against the CISA Known Exploited Vulnerabilities catalog"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.CVE})
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    refresh_interval: ClassVar[timedelta] = timedelta(hours=12)
    timeout_seconds: ClassVar[float | None] = 20.0
    base_urls: ClassVar[tuple[str, ...]] = ("https://www.cisa.gov/sites/default/files/feeds/",)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._catalog: dict[str, dict[str, Any]] = {}

    async def load(self) -> None:
        response = await self.http.get(KEV_URL)
        response.raise_for_status()
        entries = response.json()["vulnerabilities"]
        self._catalog = {str(e["cveID"]).upper(): e for e in entries if e.get("cveID")}

    async def lookup_loaded(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        entry = self._catalog.get(ioc.value)
        if entry is None:
            return self.finding(ioc, facts=[flag("Known exploited", False)])
        return self.finding(
            ioc,
            verdict=Verdict.MALICIOUS,
            facts=[
                flag("Known exploited", True),
                fact("Date added", entry.get("dateAdded")),
                fact(
                    "Product",
                    f"{entry.get('vendorProject', '')} {entry.get('product', '')}".strip(),
                ),
                fact("Name", entry.get("vulnerabilityName")),
                fact("Ransomware use", entry.get("knownRansomwareCampaignUse")),
                fact("Due date", entry.get("dueDate")),
            ],
            links=["https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
            raw=entry,
        )
