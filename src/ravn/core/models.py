"""Core data model. Field names are normative; see docs/architecture.md §4."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from ravn.intel.tlp import TLP


class IoCType(StrEnum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    SHA512 = "sha512"
    EMAIL = "email"
    CVE = "cve"
    ASN = "asn"
    BTC = "btc"
    ATTACK = "attack"
    TEXT = "text"


HASH_TYPES = frozenset({IoCType.MD5, IoCType.SHA1, IoCType.SHA256, IoCType.SHA512})
IP_TYPES = frozenset({IoCType.IPV4, IoCType.IPV6})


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


class Fact(BaseModel):
    label: str
    """English msgid, translated at render time."""
    value: str
    """Data from the source: UNTRUSTED and never translated, unless `translate_value` is set."""
    translate_value: bool = False
    """True only when `value` is one of Ravn's own msgids (e.g. "yes"), never for source data."""


FindingStatus = Literal["ok", "not_found", "error", "timeout", "skipped", "withheld"]


class Finding(BaseModel):
    provider: str
    provider_name: str
    ioc: IoC
    status: FindingStatus
    verdict: Verdict = Verdict.UNKNOWN
    score: int | None = Field(default=None, ge=0, le=100)
    facts: list[Fact] = []
    tags: list[str] = []
    links: list[str] = []
    """Links to the provider's own web UI (https only)."""
    tlp: TLP
    raw: dict[str, Any] = {}
    error: str | None = None
    """English msgid for status error/timeout/skipped."""
    cached: bool = False
    fetched_at: datetime


class PlatformContext(BaseModel):
    guild_id: str | None = None
    channel_id: str | None = None
    parent_channel_id: str | None = None
    """Set for threads and forum posts: access is matched on this, not on `channel_id`."""
    is_dm: bool = False


class Request(BaseModel):
    platform: Literal["discord", "api", "mcp", "cli"]
    context: PlatformContext = PlatformContext()
    user_id: str
    team: str | None
    locale: str = "en"
    task: str
    args: dict[str, str] = {}
    query_tlp: TLP = TLP.GREEN


class TaskResult(BaseModel):
    id: str
    """UUIDv7; used by export and "show in my language"."""
    task: str
    ioc: IoC
    request: Request
    findings: list[Finding]
    """Findings at or below the team's TLP ceiling."""
    private_findings: list[Finding] = []
    """Findings above the ceiling, for the requester only (team `ephemeral_above_ceiling`)."""
    withheld: dict[TLP, int] = {}
    """Count of findings withheld by the TLP ceiling, per label."""
    verdict: Verdict
    tlp: TLP
    """Highest TLP among `findings`."""
    started_at: datetime
    finished_at: datetime
