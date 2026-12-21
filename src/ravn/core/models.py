"""Core data model. Field names are normative; see docs/architecture.md §4."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict


class IoCType(StrEnum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    CIDR = "cidr"
    """A whole address block, queried as one range (ADR-0030)."""

    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    SHA512 = "sha512"
    EMAIL = "email"
    CVE = "cve"
    KB = "kb"
    """A Microsoft Knowledge Base article number, e.g. KB5034441."""

    ASN = "asn"
    BTC = "btc"
    ATTACK = "attack"
    PHONE = "phone"
    """An international phone number in E.164 form, e.g. +31612345678."""


HASH_TYPES = frozenset({IoCType.MD5, IoCType.SHA1, IoCType.SHA256, IoCType.SHA512})
IP_TYPES = frozenset({IoCType.IPV4, IoCType.IPV6})
IP_LIKE_TYPES = IP_TYPES | {IoCType.CIDR}
"""Types the `ip` lookup answers; a CIDR value is queried as one whole range by default."""


class IoC(BaseModel):
    model_config = ConfigDict(frozen=True)

    type: IoCType
    value: str
    """Normalised and refanged, e.g. ``example.com``."""

    original: str
    """Exactly what the user sent."""


class Verdict(StrEnum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    HARMLESS = "harmless"
    UNKNOWN = "unknown"

    @property
    def severity(self) -> int:
        """Ordering used for aggregation: malicious > suspicious > harmless > unknown."""
        return _SEVERITY[self]


_SEVERITY = {Verdict.UNKNOWN: 0, Verdict.HARMLESS: 1, Verdict.SUSPICIOUS: 2, Verdict.MALICIOUS: 3}


class Request(BaseModel):
    """One question. There is one caller shape now: the HTTP API."""

    lookup: str
    """The lookup function that answers it, e.g. ``ip``."""

    provider: str | None = None
    """Set on the dedicated per-provider calls (ADR-0030): only this provider is queried and the
    answer is cached under its own key, so it never mixes with the combined fan-out."""


class ProviderEntry(BaseModel):
    """One provider's answer about one indicator (ADR-0028). Never carries the API key."""

    provider: str
    ioc: IoC
    status: str
    """`ok`, `not_configured`, `http`, `timeout`, `unreachable`, `parse` or `error`."""

    verdict: Verdict = Verdict.UNKNOWN
    data: Any = None
    """The provider's raw JSON answer, bounded at read time."""

    error: str | None = None
    fetched_at: datetime


class LookupResult(BaseModel):
    id: str
    """UUIDv7; identifies the cached lookup entry in the lookup cache (ADR-0025)."""

    lookup: str
    ioc: IoC
    request: Request
    verdict: Verdict
    """The aggregated worst verdict across the provider entries (ADR-0028)."""

    entries: list[ProviderEntry] = []
    """One entry per provider that was queried for this indicator."""

    started_at: datetime
    finished_at: datetime
