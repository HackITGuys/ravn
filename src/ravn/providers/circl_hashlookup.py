"""CIRCL hashlookup: is this hash a known, legitimate file (NSRL and other sets)?

API docs: https://hashlookup.circl.lu/
Mode:     lookup
Client:   httpx
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import timedelta
from typing import Any, ClassVar

from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.i18n import N_
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, fact

BASE_URL = "https://hashlookup.circl.lu/lookup/"
_KINDS = {IoCType.MD5: "md5", IoCType.SHA1: "sha1", IoCType.SHA256: "sha256"}


class CIRCLHashlookupProvider(BaseProvider):
    name: ClassVar[str] = "circl_hashlookup"
    display_name: ClassVar[str] = "CIRCL hashlookup"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset(_KINDS)
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    rate_limit: ClassVar[RateLimit] = RateLimit(per_second=5)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=24)
    base_urls: ClassVar[tuple[str, ...]] = (BASE_URL,)

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        response = await self.http.get(
            f"{BASE_URL}{_KINDS[ioc.type]}/{ioc.value}", headers={"Accept": "application/json"}
        )
        if response.status_code == 404:  # not a known file; says nothing about malice
            return self.not_found(ioc)
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        known_malicious = bool(data.get("KnownMalicious"))
        return self.finding(
            ioc,
            verdict=Verdict.MALICIOUS if known_malicious else Verdict.HARMLESS,
            facts=[
                fact(N_("Known file"), data.get("FileName")),
                fact(N_("Source"), data.get("source") or data.get("db")),
                fact(N_("Trust score"), data.get("hashlookup:trust")),
                fact(N_("Known malicious by"), data.get("KnownMalicious")),
            ],
            raw=data,
        )
