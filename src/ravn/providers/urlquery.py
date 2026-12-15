"""urlquery.net: find the analysis report urlquery already made for a URL.

API docs: https://docs.urlquery.net/docs/api/reports
Mode:     lookup (report search). Ravn never submits here: a submission makes the URL and
          its screenshot visible to other accounts unless an access level is set, which is
          not something a read-only lookup may decide.
Client:   httpx. One GET, JSON in, JSON out, so there is no SDK to add (ADR-0003).
Requirements: FR-ENG-02, FR-ENG-03, FR-ENG-09, NFR-SEC-02

The report is evidence of one visit at one time, not a verdict, and everything captured in
it comes from the analyzed page, which is attacker-controlled.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import timedelta
from typing import Any, ClassVar
from urllib.parse import quote, urlsplit

from pydantic import BaseModel, ConfigDict, Field

from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, ProviderError, fact

BASE_URL = "https://api.urlquery.net/public/v2/"
SEARCH_URL = f"{BASE_URL}reports/search"
UI_URL = "https://urlquery.net/report/"

MAX_RESULTS = 25
"""`limit` for one search: the documented default, and one request costs the same at any size."""

# Verdicts urlquery's own rules and its analyzers use for a conclusion of malice
# (https://docs.urlquery.net/docs/concepts/detections). Anything below that is evidence,
# not proof: an IDS alert on third-party traffic is often an ad or a CDN, and a report with
# no alerts is not evidence that the page is safe. `severity` is left out on purpose: the
# vendor documentation shows it both as `high`/`medium`/`low`/`audit` and as a number.
MALICIOUS_VERDICTS = frozenset({"phishing", "scam", "fraud", "malware", "malicious"})
SUSPICIOUS_AT_ALERTS = 1
"""A report with any alert at all is worth a closer look, and no more than that."""
CLEAN_SEVERITIES = frozenset({"none"})
"""A blocklist's clean answer arrives as an alert with severity `none` (vendor docs)."""


class _URLRef(BaseModel):
    """A URL as urlquery stores it. Source data: untrusted."""

    model_config = ConfigDict(extra="ignore")

    schema_: str | None = Field(default=None, alias="schema")
    addr: str | None = None
    """Host, path and query, without the scheme (the form search fields match)."""
    domain: str | None = None


class _Address(BaseModel):
    """Where the URL answered from. Source data: untrusted."""

    model_config = ConfigDict(extra="ignore")

    addr: str | None = None
    asn: int | None = None
    as_: str | None = Field(default=None, alias="as")
    country: str | None = None


class _Final(BaseModel):
    """Where the analysis ended up. Source data: untrusted."""

    model_config = ConfigDict(extra="ignore")

    url: _URLRef | None = None
    title: str | None = None


class _Alert(BaseModel):
    """One detection source's alert. Source data: untrusted."""

    model_config = ConfigDict(extra="ignore")

    sensor_name: str | None = None
    alert: str | None = None
    verdict: str | None = None
    severity: str | None = None
    trigger: str | None = None


class _Detection(BaseModel):
    """The alerts on a report, by source (an absent source is an empty list)."""

    model_config = ConfigDict(extra="ignore")

    ids: list[_Alert] = Field(default_factory=list)
    urlquery: list[_Alert] = Field(default_factory=list)
    analyzer: list[_Alert] = Field(default_factory=list)

    @property
    def alerts(self) -> list[_Alert]:
        return [*self.ids, *self.urlquery, *self.analyzer]


class _Report(BaseModel):
    """A report overview: the fields Ravn uses out of it."""

    model_config = ConfigDict(extra="ignore")

    report_id: str
    date: str | None = None
    tags: list[str] = Field(default_factory=list)
    url: _URLRef | None = None
    """The submitted URL: this is what a search matches."""
    final: _Final | None = None
    ip: _Address | None = None
    detection: _Detection = Field(default_factory=_Detection)


class _Page(BaseModel):
    model_config = ConfigDict(extra="ignore")

    total_hits: int | None = None


class _SearchData(BaseModel):
    model_config = ConfigDict(extra="ignore")

    items: list[_Report] = Field(default_factory=list)
    page: _Page | None = None


class _ErrorBody(BaseModel):
    model_config = ConfigDict(extra="ignore")

    error: str | None = None
    """The stable code to match on, e.g. `BAD_REQUEST`; `message` is for people."""


class _SearchResponse(BaseModel):
    """The documented envelope: `data` on success, `error` on failure."""

    model_config = ConfigDict(extra="ignore")

    success: bool = True
    data: _SearchData | None = None
    error: _ErrorBody | None = None


def _addr(value: str) -> str:
    """The address form urlquery searches: host, path and query, no scheme or fragment."""
    parts = urlsplit(value)
    addr = f"{parts.netloc}{parts.path}" if parts.netloc else parts.path or value
    return f"{addr}?{parts.query}" if parts.query else addr


def _expression(value: str) -> str:
    """A search expression for exactly this submitted URL.

    `url.addr` is the submitted URL's address; final and contacted URLs are separate fields
    (https://urlquery.net/help/search). The value is escaped for the quoted form, and the
    results are re-checked in `_matches()` rather than trusting the search to be exact.
    TODO: verify whether a quoted `url.addr` value is an exact match or a soft one; the
    client-side check in `_matches()` assumes it may be soft.
    """
    escaped = _addr(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'url.addr:"{escaped}"'


def _matches(report: _Report, value: str) -> bool:
    """Is this report about exactly the URL we asked about? Source data is not trusted."""
    stored = report.url
    if stored is None or not stored.addr:
        return False
    if stored.addr.rstrip("/") != _addr(value).rstrip("/"):
        return False
    asked = urlsplit(value)
    if stored.schema_ and asked.scheme:
        return stored.schema_.lower() == asked.scheme.lower()
    return True


def _verdict(alerts: Sequence[_Alert]) -> Verdict:
    verdicts = {(alert.verdict or "").strip().lower() for alert in alerts} - {""}
    if verdicts & MALICIOUS_VERDICTS:
        return Verdict.MALICIOUS
    raised = [
        alert for alert in alerts if (alert.severity or "").strip().lower() not in CLEAN_SEVERITIES
    ]
    if len(raised) >= SUSPICIOUS_AT_ALERTS:
        return Verdict.SUSPICIOUS
    return Verdict.UNKNOWN


def _report_id(report_id: str) -> str | None:
    """A link only for a plausible report UUID: the value is source data, not our text."""
    return report_id if report_id.replace("-", "").isalnum() else None


class URLqueryProvider(BaseProvider):
    """Existing urlquery.net reports for a URL: what the page loaded and what was detected."""

    name: ClassVar[str] = "urlquery"
    display_name: ClassVar[str] = "urlquery.net"
    about: ClassVar[str] = "returns the existing urlquery.net report for the URL"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.URL})
    default_tlp: ClassVar[TLP] = TLP.GREEN
    discloses_query: ClassVar[bool] = False  # a search only reads reports; it submits nothing
    # TODO: verify. The vendor publishes no fixed numbers: every response carries a
    # `RateLimit-Policy` header and the limits depend on the account's plan, whose example is
    # 100 a minute, 500 an hour and 1000 a day. These are deliberately conservative until an
    # operator's plan is known (docs/providers.md also marks the limit "TODO: verify").
    rate_limit: ClassVar[RateLimit] = RateLimit(per_minute=10, per_hour=100, per_day=500)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=6)
    """A finished report does not change; new reports for a URL can appear, hence not longer."""
    base_urls: ClassVar[tuple[str, ...]] = (BASE_URL,)
    credential_attr: ClassVar[str] = "urlquery_api_key"

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        expression = _expression(ioc.value)
        response = await self.http.get(
            SEARCH_URL,
            params={"query": expression, "limit": MAX_RESULTS},
            headers={
                "Accept": "application/json",
                "x-apikey": self.secret(self.settings.urlquery_api_key),  # never in the URL
            },
        )
        if response.status_code == 404:
            return self.not_found(ioc)
        response.raise_for_status()  # turned into an error finding by run_lookup()

        body: dict[str, Any] = response.json()
        payload = _SearchResponse.model_validate(body)
        if not payload.success:
            code = (payload.error.error if payload.error else None) or ""
            raise ProviderError(f"urlquery rejected the search ({code[:40] or 'no code'})")
        if payload.data is None:
            raise ValueError("urlquery returned no data")
        reports = [report for report in payload.data.items if _matches(report, ioc.value)]
        if not reports:
            # The entire original response is stored; the output trims it (ADR-0017).
            return self.not_found(ioc, raw=body)

        # Newest first: the search order is the vendor's, and a report is dated.
        report = max(reports, key=lambda item: item.date or "")
        alerts = report.detection.alerts
        link_id = _report_id(report.report_id)
        return self.finding(
            ioc,
            verdict=_verdict(alerts),
            facts=[
                fact("Alerts", len(alerts)),
                fact("urlquery alerts", len(report.detection.urlquery)),
                fact("IDS alerts", len(report.detection.ids)),
                fact("Analyzer alerts", len(report.detection.analyzer)),
                fact(
                    "Matching reports",
                    payload.data.page.total_hits if payload.data.page else None,
                ),
                fact("Report date", (report.date or "")[:10]),
                fact("Page title", report.final.title if report.final else None),
                fact("Final URL", _final_url(report.final)),
                fact("Server IP", report.ip.addr if report.ip else None),
                fact("Country", report.ip.country if report.ip else None),
                fact("Network", report.ip.as_ if report.ip else None),
            ],
            tags=report.tags,
            links=[f"{UI_URL}{quote(link_id, safe='')}"] if link_id else [],
            raw=body,  # the entire original response, every report the search returned
        )


def _final_url(final: _Final | None) -> str | None:
    if final is None or final.url is None or not final.url.addr:
        return None
    return f"{final.url.schema_}://{final.url.addr}" if final.url.schema_ else final.url.addr
