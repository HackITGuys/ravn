"""RDAP: registration data for domains, IP networks and ASNs (the WHOIS replacement).

API docs: https://data.iana.org/rdap/ (bootstrap) · RFC 9082 / RFC 9083
Mode:     lookup
Client:   httpx. The SSRF allowlist is the IANA bootstrap plus the HTTPS RDAP servers it
          lists, which IANA publishes; user input never chooses the server.
"""

from __future__ import annotations

import asyncio
import ipaddress
import time
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar
from urllib.parse import quote

from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.i18n import N_
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, fact

BOOTSTRAP_URL = "https://data.iana.org/rdap/"
BOOTSTRAP_TTL = 24 * 3600
NEW_DOMAIN_DAYS = 30

type _Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class RDAPProvider(BaseProvider):
    name: ClassVar[str] = "rdap"
    display_name: ClassVar[str] = "RDAP"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset(
        {IoCType.DOMAIN, IoCType.IPV4, IoCType.IPV6, IoCType.ASN}
    )
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    rate_limit: ClassVar[RateLimit] = RateLimit(per_second=2)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=24)
    base_urls: ClassVar[tuple[str, ...]] = (BOOTSTRAP_URL,)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._tlds: dict[str, str] = {}
        self._networks: list[tuple[_Network, str]] = []
        self._asns: list[tuple[int, int, str]] = []
        self._loaded_at = 0.0
        self._lock = asyncio.Lock()

    async def _bootstrap(self) -> None:
        if time.monotonic() - self._loaded_at < BOOTSTRAP_TTL and self._tlds:
            return
        async with self._lock:
            if time.monotonic() - self._loaded_at < BOOTSTRAP_TTL and self._tlds:
                return
            servers: set[str] = set()
            tlds: dict[str, str] = {}
            networks: list[tuple[_Network, str]] = []
            asns: list[tuple[int, int, str]] = []
            for kind in ("dns", "ipv4", "ipv6", "asn"):
                response = await self.http.get(f"{BOOTSTRAP_URL}{kind}.json")
                response.raise_for_status()
                for keys, urls in response.json()["services"]:
                    https = [
                        u if u.endswith("/") else f"{u}/" for u in urls if u.startswith("https://")
                    ]
                    if not https:
                        continue
                    servers.add(https[0])
                    for key in keys:
                        if kind == "dns":
                            tlds[key.lower()] = https[0]
                        elif kind == "asn":
                            low, _, high = key.partition("-")
                            asns.append((int(low), int(high or low), https[0]))
                        else:
                            networks.append((ipaddress.ip_network(key), https[0]))
            self._tlds, self._networks, self._asns = tlds, networks, asns
            self.http.base_urls = (BOOTSTRAP_URL, *sorted(servers))
            self._loaded_at = time.monotonic()

    def _server(self, ioc: IoC) -> tuple[str, str] | None:
        if ioc.type is IoCType.DOMAIN:
            server = self._tlds.get(ioc.value.rsplit(".", 1)[-1])
            return (server, f"domain/{quote(ioc.value, safe='')}") if server else None
        if ioc.type is IoCType.ASN:
            number = int(ioc.value[2:])
            for low, high, url in self._asns:
                if low <= number <= high:
                    return url, f"autnum/{number}"
            return None
        ip = ipaddress.ip_address(ioc.value)
        best = max(
            ((net, url) for net, url in self._networks if ip.version == net.version and ip in net),
            key=lambda item: item[0].prefixlen,
            default=None,
        )
        return (best[1], f"ip/{quote(ioc.value, safe='')}") if best else None

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        await self._bootstrap()
        target = self._server(ioc)
        if target is None:
            return self.error(ioc, N_("no RDAP server is known for this indicator"))
        server, path = target
        response = await self.http.get(
            f"{server}{path}", headers={"Accept": "application/rdap+json"}
        )
        if response.status_code == 404:
            return self.not_found(ioc)
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        events = {
            str(e.get("eventAction")): str(e.get("eventDate", ""))
            for e in data.get("events") or []
            if isinstance(e, dict)
        }
        registered = events.get("registration")
        age = _age_days(registered)
        verdict = Verdict.UNKNOWN
        if ioc.type is IoCType.DOMAIN and age is not None and age < NEW_DOMAIN_DAYS:
            verdict = Verdict.SUSPICIOUS  # newly registered domains are a common phishing signal
        return self.finding(
            ioc,
            verdict=verdict,
            facts=[
                fact(N_("Name"), data.get("name") or data.get("ldhName")),
                fact(N_("Registrar"), _entity_name(data, "registrar")),
                fact(N_("Registrant"), _entity_name(data, "registrant")),
                fact(N_("Registered"), registered[:10] if registered else None),
                fact(N_("Domain age (days)"), age if ioc.type is IoCType.DOMAIN else None),
                fact(N_("Expires"), events.get("expiration", "")[:10] or None),
                fact(N_("Last changed"), events.get("last changed", "")[:10] or None),
                fact(N_("Status"), ", ".join(str(s) for s in data.get("status") or [])),
                fact(N_("Country"), data.get("country")),
                fact(N_("Range"), _range(data)),
                fact(N_("Abuse contact"), _abuse_email(data)),
                fact(
                    N_("Name servers"),
                    ", ".join(
                        str(ns.get("ldhName", "")).lower()
                        for ns in data.get("nameservers") or []
                        if isinstance(ns, dict)
                    )[:200],
                ),
            ],
            raw=data,
        )


def _age_days(date: str | None) -> int | None:
    if not date:
        return None
    try:
        when = datetime.fromisoformat(date.replace("Z", "+00:00"))
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return (datetime.now(UTC) - when).days


def _range(data: Mapping[str, Any]) -> str | None:
    start, end = data.get("startAddress"), data.get("endAddress")
    return f"{start} – {end}" if start and end else None


def _vcard(entity: Mapping[str, Any], field: str) -> str | None:
    card = entity.get("vcardArray")
    if not (isinstance(card, list) and len(card) == 2 and isinstance(card[1], list)):
        return None
    for item in card[1]:
        if isinstance(item, list) and len(item) >= 4 and item[0] == field:
            return str(item[3])
    return None


def _entities(data: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    found: list[Mapping[str, Any]] = []
    stack = list(data.get("entities") or [])
    while stack and len(found) < 50:
        entity = stack.pop(0)
        if isinstance(entity, Mapping):
            found.append(entity)
            stack.extend(entity.get("entities") or [])
    return found


def _entity_name(data: Mapping[str, Any], role: str) -> str | None:
    for entity in _entities(data):
        if role in (entity.get("roles") or []):
            return _vcard(entity, "fn") or entity.get("handle")
    return None


def _abuse_email(data: Mapping[str, Any]) -> str | None:
    for entity in _entities(data):
        if "abuse" in (entity.get("roles") or []):
            return _vcard(entity, "email")
    return None
