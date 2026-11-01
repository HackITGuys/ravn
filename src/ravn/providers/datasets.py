"""Context datasets checked locally: Tor exit nodes and cloud-provider IP ranges.

Docs:   https://check.torproject.org/torbulkexitlist · https://ip-ranges.amazonaws.com/ip-ranges.json
        https://www.gstatic.com/ipranges/cloud.json · https://www.cloudflare.com/ips/
Mode:   dataset (downloaded and refreshed; no query leaves Ravn)
TODO:   Azure "Service Tags" has no stable download URL yet.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from datetime import timedelta
from typing import Any, ClassVar

from ravn.core.models import Fact, Finding, IoC, IoCType
from ravn.i18n import N_
from ravn.intel.tlp import TLP
from ravn.logging import get_logger
from ravn.providers.base import DatasetProvider, fact, flag

log = get_logger(__name__)

TOR_URL = "https://check.torproject.org/torbulkexitlist"
AWS_URL = "https://ip-ranges.amazonaws.com/ip-ranges.json"
GCP_URL = "https://www.gstatic.com/ipranges/cloud.json"
CLOUDFLARE_URLS = ("https://www.cloudflare.com/ips-v4", "https://www.cloudflare.com/ips-v6")

type _Network = ipaddress.IPv4Network | ipaddress.IPv6Network


class TorExitsProvider(DatasetProvider):
    name: ClassVar[str] = "tor_exits"
    display_name: ClassVar[str] = "Tor exit list"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4, IoCType.IPV6})
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    refresh_interval: ClassVar[timedelta] = timedelta(hours=1)
    base_urls: ClassVar[tuple[str, ...]] = ("https://check.torproject.org/",)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._exits: frozenset[str] = frozenset()

    async def load(self) -> None:
        response = await self.http.get(TOR_URL)
        response.raise_for_status()
        exits = set()
        for line in response.text.splitlines():
            try:
                exits.add(str(ipaddress.ip_address(line.strip())))
            except ValueError:
                continue
        self._exits = frozenset(exits)

    async def lookup_loaded(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        return self.finding(ioc, facts=[flag(N_("Tor exit node"), ioc.value in self._exits)])


class CloudRangesProvider(DatasetProvider):
    name: ClassVar[str] = "cloud_ranges"
    display_name: ClassVar[str] = "Cloud ranges"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4, IoCType.IPV6})
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    refresh_interval: ClassVar[timedelta] = timedelta(hours=24)
    timeout_seconds: ClassVar[float | None] = 20.0
    base_urls: ClassVar[tuple[str, ...]] = (
        "https://ip-ranges.amazonaws.com/",
        "https://www.gstatic.com/ipranges/",
        "https://www.cloudflare.com/",
    )

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._ranges: list[tuple[_Network, str, str, str]] = []

    async def load(self) -> None:
        ranges: list[tuple[_Network, str, str, str]] = []
        failures: list[Exception] = []
        for loader in (self._aws, self._gcp, self._cloudflare):
            try:
                ranges.extend(await loader())
            except Exception as exc:  # one unavailable list must not hide the others
                failures.append(exc)
                log.warning("cloud range list failed", extra={"list": loader.__name__})
        if not ranges:
            raise failures[-1] if failures else ValueError("no cloud ranges")
        self._ranges = ranges

    async def _aws(self) -> list[tuple[_Network, str, str, str]]:
        response = await self.http.get(AWS_URL)
        response.raise_for_status()
        data = response.json()
        out = []
        for key, entries in (
            ("ip_prefix", data.get("prefixes", [])),
            ("ipv6_prefix", data.get("ipv6_prefixes", [])),
        ):
            for entry in entries:
                out.append(
                    (
                        ipaddress.ip_network(entry[key]),
                        "AWS",
                        str(entry.get("service", "")),
                        str(entry.get("region", "")),
                    )
                )
        return out

    async def _gcp(self) -> list[tuple[_Network, str, str, str]]:
        response = await self.http.get(GCP_URL)
        response.raise_for_status()
        out = []
        for entry in response.json().get("prefixes", []):
            prefix = entry.get("ipv4Prefix") or entry.get("ipv6Prefix")
            if prefix:
                out.append(
                    (
                        ipaddress.ip_network(prefix),
                        "Google Cloud",
                        str(entry.get("service", "")),
                        str(entry.get("scope", "")),
                    )
                )
        return out

    async def _cloudflare(self) -> list[tuple[_Network, str, str, str]]:
        out = []
        for url in CLOUDFLARE_URLS:
            response = await self.http.get(url)
            response.raise_for_status()
            for line in response.text.split():
                out.append((ipaddress.ip_network(line.strip()), "Cloudflare", "", ""))
        return out

    async def lookup_loaded(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        ip = ipaddress.ip_address(ioc.value)
        matches = [r for r in self._ranges if r[0].version == ip.version and ip in r[0]]
        if not matches:
            return self.finding(
                ioc,
                facts=[
                    Fact(
                        label=N_("Cloud provider"),
                        value=N_("not a cloud provider address"),
                        translate_value=True,
                    )
                ],
            )
        # Most specific prefix wins; AWS lists generic "AMAZON" entries next to the real service.
        matches.sort(key=lambda r: (r[0].prefixlen, r[2] != "AMAZON"), reverse=True)
        network, provider, service, region = matches[0]
        return self.finding(
            ioc,
            facts=[
                fact(N_("Cloud provider"), provider),
                fact(N_("Service"), service),
                fact(N_("Region"), region),
                fact(N_("Network"), str(network)),
            ],
        )
