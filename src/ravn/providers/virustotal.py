"""VirusTotal: multi-engine verdicts for files, URLs, domains and IP addresses.

API docs: https://docs.virustotal.com/reference
Mode:     lookup, and submit (ask for a new analysis of a URL, or upload a sample when
          RAVN_VIRUSTOTAL_ALLOW_UPLOAD=true). VirusTotal has no visibility setting: a
          submitted URL is analysed and its report is public, and an uploaded file is shared
          with the engines, which is why the upload is off unless an operator turns it on.
Client:   vt-py, VirusTotal's official SDK (Apache-2.0). It is asynchronous, so it runs on
          the event loop; Ravn's rate limiter still gates every call.
"""

from __future__ import annotations

import asyncio
import base64
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, ClassVar
from urllib.parse import quote

import vt

from ravn.core.models import ErrorType, Fact, Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, ProviderError, fact

UI_URL = "https://www.virustotal.com/gui/"
MALICIOUS_AT = 3

_COLLECTIONS = {
    IoCType.MD5: ("files", "file"),
    IoCType.SHA1: ("files", "file"),
    IoCType.SHA256: ("files", "file"),
    IoCType.DOMAIN: ("domains", "domain"),
    IoCType.IPV4: ("ip_addresses", "ip-address"),
    IoCType.IPV6: ("ip_addresses", "ip-address"),
    IoCType.URL: ("urls", "url"),
}

_FILE_TYPES = frozenset({IoCType.MD5, IoCType.SHA1, IoCType.SHA256})

_UNAUTHENTICATED = frozenset(
    {"UnauthorizedError", "AuthenticationRequiredError", "WrongCredentialsError"}
)
_THROTTLED = frozenset({"QuotaExceededError", "TooManyRequestsError"})


def url_id(url: str) -> str:
    """VirusTotal's identifier for a URL: unpadded URL-safe base64."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _message(code: str) -> str:
    """Turn a VirusTotal error code into something an operator can act on."""
    if code in _UNAUTHENTICATED:
        return "authentication failed (check the API key)"
    if code in _THROTTLED:
        return "rate limited by the source"
    if code == "ServerError":
        return "the source had an internal error"
    return "unexpected response from the source"


class VirusTotalProvider(BaseProvider):
    name: ClassVar[str] = "virustotal"
    display_name: ClassVar[str] = "VirusTotal"
    about: ClassVar[str] = "looks the indicator up in the VirusTotal analysis database"
    score_meaning: ClassVar[str] = "score = % of engines flagging it as malicious"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset(_COLLECTIONS)
    default_tlp: ClassVar[TLP] = TLP.GREEN  # terms of service restrict redistribution
    rate_limit: ClassVar[RateLimit] = RateLimit(per_minute=4, per_day=500)  # public API
    cache_ttl: ClassVar[timedelta] = timedelta(hours=6)
    credential_attr: ClassVar[str] = "virustotal_api_key"
    supports_submit: ClassVar[bool] = True
    base_urls: ClassVar[tuple[str, ...]] = ("https://www.virustotal.com/api/v3/",)
    """Only for the reachability check: the SDK owns the request path (ravn/health.py)."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._sdk: vt.Client | None = None

    @property
    def sdk(self) -> vt.Client:
        """The SDK client. It is built on first use so that a disabled source allocates nothing."""
        if self._sdk is None:
            self._sdk = vt.Client(
                self.secret(self.settings.virustotal_api_key),
                agent="ravn",
                timeout=max(1, round(self.timeout)),
            )
        return self._sdk

    async def aclose(self) -> None:
        if self._sdk is not None:
            await self._sdk.close_async()

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        collection, ui = _COLLECTIONS[ioc.type]
        object_id = url_id(ioc.value) if ioc.type is IoCType.URL else ioc.value
        path = f"/{collection}/{quote(object_id, safe='')}"
        try:
            obj = await self.sdk_await(self.sdk.get_object_async, path)
        except vt.error.APIError as exc:
            if exc.code == "NotFoundError":
                return self.not_found(ioc)
            raise ProviderError(_message(exc.code)) from exc
        data: dict[str, Any] = obj.to_dict()
        attributes: dict[str, Any] = data.get("attributes") or {}
        stats: dict[str, int] = attributes.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        harmless = int(stats.get("harmless", 0))
        engines = sum(int(v) for v in stats.values()) or None
        if malicious >= MALICIOUS_AT:
            verdict = Verdict.MALICIOUS
        elif malicious or suspicious:
            verdict = Verdict.SUSPICIOUS
        elif harmless and ioc.type not in (IoCType.MD5, IoCType.SHA1, IoCType.SHA256):
            verdict = Verdict.HARMLESS
        else:
            verdict = Verdict.UNKNOWN
        threat = (attributes.get("popular_threat_classification") or {}).get(
            "suggested_threat_label"
        )
        analysed = attributes.get("last_analysis_date")
        return self.finding(
            ioc,
            verdict=verdict,
            score=round(100 * malicious / engines) if engines else None,
            facts=[
                fact("Detections", f"{malicious}/{engines}" if engines else None),
                fact("Suspicious", suspicious or None),
                fact("Threat label", threat),
                fact("Type", attributes.get("type_description")),
                fact("Name", attributes.get("meaningful_name")),
                fact("Reputation", attributes.get("reputation")),
                fact("Network owner", attributes.get("as_owner")),
                fact("Last analysis", _date(analysed)),
            ],
            tags=attributes.get("tags") or [],
            links=[f"{UI_URL}{ui}/{quote(object_id, safe='')}"],
            raw=data,
        )

    async def submit(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        """Send this indicator to VirusTotal and return the analysis it queued.

        A submitted URL is fetched and analysed by VirusTotal, and the resulting report is
        public: the source has no per-submission visibility, so a submit belongs to the
        query's TLP decision alone (the engine refuses submits at AMBER and above). Uploading
        a file is a second, bigger disclosure, so it needs `RAVN_VIRUSTOTAL_ALLOW_UPLOAD=true`
        and returns a skipped finding that names the setting when that flag is off.
        """
        if ioc.type is IoCType.URL:
            return await self._submit_url(ioc)
        if ioc.type in _FILE_TYPES:
            return await self._submit_file(ioc, params)
        return self.skipped(
            ioc, "VirusTotal cannot submit this indicator type", type=ErrorType.UNSUPPORTED
        )

    async def _submit_url(self, ioc: IoC) -> Finding:
        analysis: Any = await self._scan(self.sdk.scan_url_async, ioc.value)
        data: dict[str, Any] = analysis.to_dict()
        return self.finding(
            ioc,
            verdict=Verdict.UNKNOWN,  # a queued analysis says nothing about the URL yet
            facts=_analysis_facts(data),
            # The URL's GUI page is where the analysis this submission queued shows up.
            links=[f"{UI_URL}url/{quote(url_id(ioc.value), safe='')}"],
            raw=data,
        )

    async def _submit_file(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        if not self.settings.virustotal_allow_upload:
            return self.skipped(
                ioc, "file upload is off: set RAVN_VIRUSTOTAL_ALLOW_UPLOAD=true to send samples"
            )
        path = params.get("path")
        # TODO: verify. `path` is Ravn's own name for the sample to upload; the parameter list
        # of a submit lookup belongs to the lookup file schema (tasks/, docs/commands.md).
        if not isinstance(path, str) or not path:
            return self.skipped(
                ioc,
                "file upload needs the sample: no `path` was given",
                type=ErrorType.UNSUPPORTED,
            )
        try:
            sample = await asyncio.to_thread(Path(path).open, "rb")  # never block the loop
        except OSError as exc:
            raise ProviderError("could not read the sample to upload") from exc
        with sample:
            analysis: Any = await self._scan(self.sdk.scan_file_async, sample)
        data: dict[str, Any] = analysis.to_dict()
        return self.finding(
            ioc,
            verdict=Verdict.UNKNOWN,
            facts=_analysis_facts(data),
            links=[f"{UI_URL}file/{quote(ioc.value, safe='')}"],
            raw=data,
        )

    async def _scan(self, call: Any, target: Any) -> Any:
        """One SDK submission, with a VirusTotal error turned into a Ravn message."""
        try:
            return await self.sdk_await(call, target)
        except vt.error.APIError as exc:
            raise ProviderError(_message(exc.code)) from exc


def _analysis_facts(data: Mapping[str, Any]) -> list[Fact]:
    """The few fields an analysis object carries when the submission is accepted."""
    attributes: Mapping[str, Any] = data.get("attributes") or {}
    return [
        fact("Analysis ID", data.get("id")),
        fact("Status", attributes.get("status")),
        fact("Queued", _date(attributes.get("date"))),
    ]


def _date(epoch: object) -> str | None:
    if isinstance(epoch, int | float):
        return datetime.fromtimestamp(epoch, UTC).strftime("%Y-%m-%d")
    return None
