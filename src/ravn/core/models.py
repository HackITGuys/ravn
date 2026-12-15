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
    KB = "kb"
    """A Microsoft Knowledge Base article number, e.g. KB5034441."""
    ASN = "asn"
    BTC = "btc"
    ATTACK = "attack"
    PHONE = "phone"
    """An international phone number in E.164 form, e.g. +31612345678."""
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
    """English label written by Ravn itself."""
    value: str
    """Either Ravn's own text or data from the source: UNTRUSTED, never interpreted."""


FindingStatus = Literal["ok", "not_found", "error", "timeout", "skipped"]


class ErrorType(StrEnum):
    """What went wrong, in one vocabulary for every source (ADR-0013)."""

    HTTP = "http"
    """The source answered with an HTTP error status; `code` carries it."""

    TIMEOUT = "timeout"
    QUOTA = "quota"
    """The source's daily quota is used up."""

    NOT_CONFIGURED = "not_configured"
    """The source is disabled: a RAVN_* variable is missing."""

    DISABLED = "disabled"
    """The source is switched off in RAVN_PROVIDERS_DISABLED."""

    OPSEC = "opsec"
    """Skipped because the query's TLP would disclose the indicator."""

    UNSUPPORTED = "unsupported"
    """The source cannot answer this indicator or this request."""

    CIRCUIT_OPEN = "circuit_open"
    """Paused after repeated failures."""

    UNSAFE_REQUEST = "unsafe_request"
    """Blocked by the SSRF guard (NFR-SEC-02)."""

    UNREACHABLE = "unreachable"
    """The source could not be reached at all."""

    PARSE = "parse"
    """The source's response could not be parsed."""

    PROVIDER = "provider"
    """The provider translated the failure itself (ProviderError)."""

    INTERNAL = "internal"


class ErrorInfo(BaseModel):
    """The standard error definition of an IOC response (ADR-0013).

    `code` is the HTTP status the source answered with, when there was one; it is `null`
    for failures that never reached a source (timeout, not configured, internal, …).
    """

    code: int | None = None
    type: ErrorType
    message: str
    """Caller-readable text; never includes internals or secrets."""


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
    error: ErrorInfo | None = None
    """Why the source has no data, for status error/timeout/skipped (ADR-0013)."""
    cached: bool = False
    fetched_at: datetime


class Origin(BaseModel):
    """Where a bot asked the question from, so a response subscriber can answer inline there
    (ADR-0020): the platform, the channel, and the thread and/or message to reply to."""

    platform: Literal["slack", "mattermost", "teams", "discord"]
    channel_id: str = Field(min_length=1, max_length=128)
    """The channel (Slack/Mattermost/Discord) or conversation (Teams) the question came from."""

    message_id: str | None = Field(default=None, max_length=128)
    """The message to reply to, when the question was a message."""

    thread_id: str | None = Field(default=None, max_length=128)
    """The thread the question was asked in, when the platform separates threads."""


class Request(BaseModel):
    """One enrichment question. There is one caller shape now: the HTTP API."""

    lookup: str
    """The lookup function that answers it, e.g. ``ip``."""
    kind: Literal["lookup", "scan"] = "lookup"
    """Whether the answer came from a lookup or from a scan that may have submitted."""
    query_tlp: TLP = TLP.GREEN
    """OPSEC label of the question, not a label on the answer."""

    use_cache: bool = True
    """False (`no_cache` on the API): this call bypasses the caches — nothing is read from
    them and nothing is written to them, so the sources are asked again."""


class LookupResult(BaseModel):
    id: str
    """UUIDv7; used by the export endpoint."""
    lookup: str
    ioc: IoC
    request: Request
    findings: list[Finding]
    """Every finding, whatever its TLP (ADR-0006: no output ceiling)."""
    verdict: Verdict
    tlp: TLP
    """Highest TLP among the findings with data: how the whole result may be shared."""
    started_at: datetime
    finished_at: datetime
