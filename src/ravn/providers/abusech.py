"""abuse.ch platforms: URLhaus, ThreatFox, MalwareBazaar and YARAify.

One Auth-Key (RAVN_ABUSECH_AUTH_KEY, mandatory since 2025-06-30) is shared by all four.
Each platform is its own provider so results show up per platform.

API docs: https://urlhaus.abuse.ch/api/ · https://threatfox.abuse.ch/api/
          https://bazaar.abuse.ch/api/ · https://yaraify.abuse.ch/api/
Mode:     lookup (submissions are phase 2/3)
Client:   httpx
TODO:     the cross-platform Hunting API (https://hunting.abuse.ch/api/) is not used yet; its
          request format still has to be verified.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import timedelta
from typing import Any, ClassVar

from ravn.core.models import HASH_TYPES, Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, fact

URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/"
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
YARAIFY_URL = "https://yaraify-api.abuse.ch/api/v1/"


class _AbuseCH(BaseProvider):
    """Shared Auth-Key handling."""

    default_tlp: ClassVar[TLP] = TLP.CLEAR
    rate_limit: ClassVar[RateLimit] = RateLimit(per_minute=60)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=6)
    credential_attr: ClassVar[str] = "abusech_auth_key"

    def headers(self) -> dict[str, str]:
        return {
            "Auth-Key": self.secret(self.settings.abusech_auth_key),
            "Accept": "application/json",
        }


class URLhausProvider(_AbuseCH):
    name: ClassVar[str] = "abusech_urlhaus"
    display_name: ClassVar[str] = "URLhaus"
    about: ClassVar[str] = (
        "looks the URL, domain or IP up in URLhaus, the abuse.ch malware URL database"
    )
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.URL, IoCType.DOMAIN, IoCType.IPV4})
    base_urls: ClassVar[tuple[str, ...]] = (URLHAUS_URL,)

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        if ioc.type is IoCType.URL:
            response = await self.http.post(
                f"{URLHAUS_URL}url/", data={"url": ioc.value}, headers=self.headers()
            )
        else:
            response = await self.http.post(
                f"{URLHAUS_URL}host/", data={"host": ioc.value}, headers=self.headers()
            )
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        if data.get("query_status") != "ok":
            return self.not_found(ioc, raw=data)
        links = [data["urlhaus_reference"]] if data.get("urlhaus_reference") else []
        if ioc.type is IoCType.URL:
            # An exact URL listed by URLhaus is a malware distribution URL.
            return self.finding(
                ioc,
                verdict=Verdict.MALICIOUS,
                facts=[
                    fact("Status", data.get("url_status")),
                    fact("Threat", data.get("threat")),
                    fact("Date added", data.get("date_added")),
                ],
                tags=data.get("tags") or [],
                links=links,
                raw=data,
            )
        urls: list[dict[str, Any]] = data.get("urls") or []
        online = sum(1 for u in urls if u.get("url_status") == "online")
        tags = sorted({t for u in urls for t in (u.get("tags") or [])})
        # A host that served malware (e.g. a big file host) is not necessarily malicious.
        return self.finding(
            ioc,
            verdict=Verdict.SUSPICIOUS,
            facts=[
                fact("Malware URLs", data.get("url_count", len(urls))),
                fact("Online now", online),
                fact("First seen", data.get("firstseen")),
            ],
            tags=tags,
            links=links,
            raw=data,
        )


class ThreatFoxProvider(_AbuseCH):
    name: ClassVar[str] = "abusech_threatfox"
    display_name: ClassVar[str] = "ThreatFox"
    about: ClassVar[str] = (
        "looks the indicator up in ThreatFox, abuse.ch IOC database (malware, C2 servers)"
    )
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset(
        {IoCType.IPV4, IoCType.DOMAIN, IoCType.URL} | HASH_TYPES
    )
    base_urls: ClassVar[tuple[str, ...]] = (THREATFOX_URL,)

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        if ioc.type in HASH_TYPES:
            body: dict[str, Any] = {"query": "search_hash", "hash": ioc.value}
        else:
            body = {"query": "search_ioc", "search_term": ioc.value}
        response = await self.http.post(THREATFOX_URL, json=body, headers=self.headers())
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        entries = data.get("data") if data.get("query_status") == "ok" else None
        if not isinstance(entries, list):
            return self.not_found(ioc, raw=data)
        if ioc.type not in HASH_TYPES:
            # search_ioc matches substrings; keep exact hits and "ip:port" forms.
            entries = [e for e in entries if _same_ioc(str(e.get("ioc", "")), ioc.value)]
        if not entries:
            return self.not_found(ioc, raw=data)
        confidence = max(int(e.get("confidence_level") or 0) for e in entries)
        latest = entries[0]
        return self.finding(
            ioc,
            verdict=Verdict.MALICIOUS if confidence >= 50 else Verdict.SUSPICIOUS,
            score=confidence,
            facts=[
                fact("Threat type", latest.get("threat_type")),
                fact("Malware", latest.get("malware_printable")),
                fact("Confidence", f"{confidence} %"),
                fact("First seen", latest.get("first_seen")),
                fact("Last seen", latest.get("last_seen")),
                fact("Entries", len(entries)),
            ],
            tags=sorted({t for e in entries for t in (e.get("tags") or [])}),
            links=[
                f"https://threatfox.abuse.ch/ioc/{int(e['id'])}/"
                for e in entries[:3]
                if str(e.get("id", "")).isdigit()
            ],
            raw=data,
        )


def _same_ioc(listed: str, value: str) -> bool:
    return listed == value or listed.startswith(f"{value}:")


class MalwareBazaarProvider(_AbuseCH):
    name: ClassVar[str] = "abusech_malwarebazaar"
    display_name: ClassVar[str] = "MalwareBazaar"
    about: ClassVar[str] = (
        "looks the file hash up in MalwareBazaar (abuse.ch malware sample database)"
    )
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.MD5, IoCType.SHA1, IoCType.SHA256})
    base_urls: ClassVar[tuple[str, ...]] = (MALWAREBAZAAR_URL,)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        if self.settings.abusech_malwarebazaar_tier == "business" and self.tlp is TLP.CLEAR:
            self.tlp = TLP.AMBER  # commercial tier: licence terms restrict redistribution

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        response = await self.http.post(
            MALWAREBAZAAR_URL,
            data={"query": "get_info", "hash": ioc.value},
            headers=self.headers(),
        )
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        samples = data.get("data") if data.get("query_status") == "ok" else None
        if not isinstance(samples, list) or not samples:
            return self.not_found(ioc, raw=data)
        sample = samples[0]
        sha256 = str(sample.get("sha256_hash", ""))
        return self.finding(
            ioc,
            verdict=Verdict.MALICIOUS,  # MalwareBazaar only holds malware samples
            facts=[
                fact("Signature", sample.get("signature")),
                fact("File type", sample.get("file_type")),
                fact("File name", sample.get("file_name")),
                fact("First seen", sample.get("first_seen")),
                fact("Delivery method", sample.get("delivery_method")),
            ],
            tags=sample.get("tags") or [],
            links=[f"https://bazaar.abuse.ch/sample/{sha256}/"] if sha256.isalnum() else [],
            raw=data,
        )


class YARAifyProvider(_AbuseCH):
    """YARA rule matches for a file hash. Response shape: TODO verify against the docs."""

    name: ClassVar[str] = "abusech_yaraify"
    display_name: ClassVar[str] = "YARAify"
    about: ClassVar[str] = "matches the file hash against YARAify YARA rules (abuse.ch)"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.MD5, IoCType.SHA1, IoCType.SHA256})
    base_urls: ClassVar[tuple[str, ...]] = (YARAIFY_URL,)

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        response = await self.http.post(
            YARAIFY_URL,
            json={"query": "lookup_hash", "search_term": ioc.value},
            headers=self.headers(),
        )
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        result = data.get("data") if data.get("query_status") == "ok" else None
        if not isinstance(result, dict):
            return self.not_found(ioc, raw=data)
        rules: list[str] = []
        for task in result.get("tasks") or []:
            for match in task.get("static_results") or []:
                rule = match.get("rule_name")
                if isinstance(rule, str) and rule not in rules:
                    rules.append(rule)
        metadata = result.get("metadata") or {}
        sha256 = str(metadata.get("sha256_hash", ""))
        return self.finding(
            ioc,
            verdict=Verdict.SUSPICIOUS if rules else Verdict.UNKNOWN,
            facts=[
                fact("Matching YARA rules", len(rules)),
                fact("Rules", ", ".join(rules[:8])),
                fact("First seen", metadata.get("first_seen")),
            ],
            links=[f"https://yaraify.abuse.ch/sample/{sha256}/"] if sha256.isalnum() else [],
            raw=data,
        )
