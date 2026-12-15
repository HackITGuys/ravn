"""Provider behaviour against synthesised fixtures (FR-ENG-03/09/10, NFR-SEC-01/02).

Every HTTP provider runs through the same failure modes; each also has a happy-path test.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import pytest
import respx
import shodan
import vt
from ipinfo.details import Details
from ipinfo.error import APIError as IpinfoAPIError
from ipinfo.exceptions import TimeoutExceededError
from OTXv2 import InvalidAPIKey

from ravn.core.models import ErrorType, IoC, IoCType, Verdict
from ravn.intel.store import IntelStore, StoredIndicator, StoredObject
from ravn.intel.tlp import TLP
from ravn.providers import PROVIDERS, build_providers
from ravn.providers.abusech import (
    MalwareBazaarProvider,
    ThreatFoxProvider,
    URLhausProvider,
    YARAifyProvider,
)
from ravn.providers.abuseipdb import AbuseIPDBProvider
from ravn.providers.base import BaseProvider, UnsafeURLError
from ravn.providers.c99 import (
    HostToIPProvider,
    IPReputationProvider,
    IPToDomainsProvider,
    PhoneProvider,
    SubdomainProvider,
    TorCheckerProvider,
    WAFProvider,
    WhoisProvider,
)
from ravn.providers.ipinfo import IPinfoProvider
from ravn.providers.local import AttackProvider, LocalIntelProvider
from ravn.providers.misp import MISPProvider
from ravn.providers.otx import OTXProvider
from ravn.providers.shodan import ShodanProvider
from ravn.providers.urlquery import URLqueryProvider
from ravn.providers.urlscan import URLscanProvider
from ravn.providers.virustotal import VirusTotalProvider, url_id
from ravn.providers.vulnerabilities import (
    CISAKEVProvider,
    EPSSProvider,
    NVDProvider,
    VulnCheckProvider,
)

KEY = "test-secret-value-1234"
IP = IoC(type=IoCType.IPV4, value="203.0.113.10", original="203.0.113.10")
DOMAIN = IoC(type=IoCType.DOMAIN, value="example.com", original="example.com")
URL = IoC(type=IoCType.URL, value="http://example.com/payload.exe", original="x")
SHA = IoC(type=IoCType.SHA256, value="a" * 63 + "1", original="x")
CVE = IoC(type=IoCType.CVE, value="CVE-2021-44228", original="CVE-2021-44228")
PHONE = IoC(type=IoCType.PHONE, value="+31612345678", original="+31612345678")

MakeProvider = Callable[..., BaseProvider]
Fixture = Callable[[str, str], Any]

HTTP_CASES: list[tuple[type[BaseProvider], IoC, dict[str, Any]]] = [
    (AbuseIPDBProvider, IP, {"abuseipdb_api_key": KEY}),
    (SubdomainProvider, DOMAIN, {"c99_api_key": KEY}),
    (IPReputationProvider, IP, {"c99_api_key": KEY}),
    (PhoneProvider, PHONE, {"c99_api_key": KEY}),
    (WAFProvider, URL, {"c99_api_key": KEY}),
    (HostToIPProvider, DOMAIN, {"c99_api_key": KEY}),
    (IPToDomainsProvider, IP, {"c99_api_key": KEY}),
    (WhoisProvider, DOMAIN, {"c99_api_key": KEY}),
    (TorCheckerProvider, IP, {"c99_api_key": KEY}),
    (URLhausProvider, URL, {"abusech_auth_key": KEY}),
    (ThreatFoxProvider, IP, {"abusech_auth_key": KEY}),
    (MalwareBazaarProvider, SHA, {"abusech_auth_key": KEY}),
    (YARAifyProvider, SHA, {"abusech_auth_key": KEY}),
    (MISPProvider, IP, {"misp_url": "https://misp.example", "misp_api_key": KEY}),
    (URLscanProvider, DOMAIN, {"urlscan_api_key": KEY}),
    (URLqueryProvider, URL, {"urlquery_api_key": KEY}),
    (NVDProvider, CVE, {"nvd_api_key": KEY}),
    (VulnCheckProvider, CVE, {"vulncheck_api_key": KEY}),
    (EPSSProvider, CVE, {}),
    (CISAKEVProvider, CVE, {}),
]
_IDS = [cls.name for cls, _, _ in HTTP_CASES]


# Providers on a vendor SDK (ADR-0003) cannot be intercepted with respx: the SDK brings its
# own HTTP stack. They are exercised by putting a fake SDK client behind the same seam, so
# the failure modes below still run for every source.
class FakeVTClient:
    """Stands in for `vt.Client`; the provider only calls these two methods."""

    def __init__(self, result: Any = None, error: BaseException | None = None) -> None:
        self.result = result
        self.error = error

    async def get_object_async(self, path: str) -> Any:
        if self.error is not None:
            raise self.error
        return self.result

    async def close_async(self) -> None:
        return None


class FakeShodanClient:
    def __init__(self, result: Any = None, error: BaseException | None = None) -> None:
        self.result = result
        self.error = error
        self.api_rate_limit = 1

    def host(self, ips: str, history: bool = False, minify: bool = False) -> Any:
        if self.error is not None:
            raise self.error
        return self.result


class FakeOTXClient:
    def __init__(self, result: Any = None, error: BaseException | None = None) -> None:
        self.result = result
        self.error = error

    def get_indicator_details_by_section(
        self, indicator_type: Any, indicator: str, section: str = "general"
    ) -> Any:
        if self.error is not None:
            raise self.error
        return self.result


class FakeIPinfoHandler:
    def __init__(self, result: Any = None, error: BaseException | None = None) -> None:
        self.result = result
        self.error = error

    async def getDetails(self, ip_address: str, timeout: Any = None) -> Any:  # noqa: ASYNC109
        if self.error is not None:
            raise self.error
        return self.result

    async def deinit(self) -> None:
        return None


def _vt_fake(fault: str) -> Any:
    if fault == "auth":
        return FakeVTClient(error=vt.error.APIError("UnauthorizedError", "denied"))
    if fault == "timeout":
        return FakeVTClient(error=TimeoutError("timed out"))
    return FakeVTClient(
        result=vt.Object.from_dict(
            {"type": "file", "id": "x", "attributes": {"last_analysis_stats": {"malicious": "x"}}}
        )
    )


def _shodan_fake(fault: str) -> Any:
    if fault == "auth":
        return FakeShodanClient(error=shodan.APIError("Invalid API key"))
    if fault == "timeout":
        return FakeShodanClient(error=TimeoutError("timed out"))
    return FakeShodanClient(result={"ports": "not-a-list"})


def _otx_fake(fault: str) -> Any:
    if fault == "auth":
        return FakeOTXClient(error=InvalidAPIKey())
    if fault == "timeout":
        return FakeOTXClient(error=TimeoutError("timed out"))
    return FakeOTXClient(result={"pulse_info": {"count": "many"}})


class _BrokenDetails:
    """A details object whose payload is not a mapping: the provider must not trust it."""

    all = (1, 2)


def _ipinfo_fake(fault: str) -> Any:
    if fault == "auth":
        return FakeIPinfoHandler(error=IpinfoAPIError(401, {}))
    if fault == "timeout":
        return FakeIPinfoHandler(error=TimeoutExceededError())
    return FakeIPinfoHandler(result=_BrokenDetails())


SDK_CASES: list[tuple[type[BaseProvider], IoC, dict[str, Any]]] = [
    (IPinfoProvider, IP, {"ipinfo_token": KEY}),
    (ShodanProvider, IP, {"shodan_api_key": KEY}),
    (OTXProvider, DOMAIN, {"otx_api_key": KEY}),
    (VirusTotalProvider, SHA, {"virustotal_api_key": KEY}),
]
SDK_FAKES: dict[type[BaseProvider], Callable[[str], Any]] = {
    IPinfoProvider: _ipinfo_fake,
    ShodanProvider: _shodan_fake,
    OTXProvider: _otx_fake,
    VirusTotalProvider: _vt_fake,
}
_SDK_IDS = [cls.name for cls, _, _ in SDK_CASES]


def test_every_provider_is_covered() -> None:
    covered = (
        {cls for cls, _, _ in HTTP_CASES}
        | {cls for cls, _, _ in SDK_CASES}
        | {LocalIntelProvider, AttackProvider}
    )
    assert covered == set(PROVIDERS.values())


@pytest.mark.parametrize(("cls", "ioc", "settings"), HTTP_CASES, ids=_IDS)
@respx.mock
async def test_auth_error_is_reported_without_secrets(
    make_provider: MakeProvider, cls: type[BaseProvider], ioc: IoC, settings: dict[str, Any]
) -> None:
    respx.route().mock(return_value=httpx.Response(401, json={"error": f"bad key {KEY}"}))
    finding = await make_provider(cls, **settings).run_lookup(ioc, {})
    assert finding.status == "error"
    # The standard error definition (ADR-0013): HTTP code, type and message.
    assert finding.error is not None
    assert finding.error.code == 401 and finding.error.type == "http"
    assert "authentication failed" in finding.error.message
    assert KEY not in finding.model_dump_json()


@pytest.mark.parametrize(("cls", "ioc", "settings"), HTTP_CASES, ids=_IDS)
@respx.mock
async def test_server_errors_are_retried_then_reported(
    make_provider: MakeProvider, cls: type[BaseProvider], ioc: IoC, settings: dict[str, Any]
) -> None:
    route = respx.route().mock(return_value=httpx.Response(503))
    finding = await make_provider(cls, **settings).run_lookup(ioc, {})
    assert finding.status == "error"
    assert finding.error is not None and finding.error.code == 503
    assert finding.error.type == "http"
    assert route.call_count >= 3  # first try + 2 retries


@pytest.mark.parametrize(("cls", "ioc", "settings"), HTTP_CASES, ids=_IDS)
@respx.mock
async def test_timeouts(
    make_provider: MakeProvider, cls: type[BaseProvider], ioc: IoC, settings: dict[str, Any]
) -> None:
    respx.route().mock(side_effect=httpx.ConnectTimeout("timed out"))
    finding = await make_provider(cls, **settings).run_lookup(ioc, {})
    assert finding.status == "timeout"
    assert finding.error is not None
    assert finding.error.type == "timeout" and finding.error.code is None


@pytest.mark.parametrize(("cls", "ioc", "settings"), HTTP_CASES, ids=_IDS)
@respx.mock
async def test_malformed_responses(
    make_provider: MakeProvider, cls: type[BaseProvider], ioc: IoC, settings: dict[str, Any]
) -> None:
    respx.route().mock(return_value=httpx.Response(200, text="<html>maintenance</html>"))
    finding = await make_provider(cls, **settings).run_lookup(ioc, {})
    assert finding.status == "error"


@pytest.mark.parametrize(
    ("fault", "expected"),
    [("auth", "error"), ("timeout", "timeout"), ("malformed", "error")],
)
@pytest.mark.parametrize(("cls", "ioc", "settings"), SDK_CASES, ids=_SDK_IDS)
async def test_sdk_failures_are_reported_without_secrets(
    make_provider: MakeProvider,
    cls: type[BaseProvider],
    ioc: IoC,
    settings: dict[str, Any],
    fault: str,
    expected: str,
) -> None:
    provider = make_provider(cls, **settings)
    provider._sdk = SDK_FAKES[cls](fault)  # type: ignore[attr-defined]
    finding = await provider.run_lookup(ioc, {})
    assert finding.status == expected
    assert finding.error
    assert KEY not in finding.model_dump_json()


@pytest.mark.parametrize(
    ("cls", "ioc"),
    [
        (cls, ioc)
        for cls, ioc, settings in HTTP_CASES + SDK_CASES
        if settings and cls not in (URLscanProvider, NVDProvider)
    ],
)
async def test_not_configured_without_credentials(
    make_provider: MakeProvider, cls: type[BaseProvider], ioc: IoC
) -> None:
    provider = make_provider(cls)
    assert provider.is_configured() is False
    assert (await provider.run_lookup(ioc, {})).status == "skipped"


@respx.mock
async def test_429_retry_after_then_success(
    make_provider: MakeProvider, fixture_json: Fixture
) -> None:
    route = respx.get(host="api.abuseipdb.com", path="/api/v2/check").mock(
        side_effect=[
            httpx.Response(429, headers={"Retry-After": "30"}),
            httpx.Response(200, json=fixture_json("abuseipdb", "malicious")),
        ]
    )
    finding = await make_provider(AbuseIPDBProvider, abuseipdb_api_key=KEY).run_lookup(IP, {})
    assert finding.status == "ok" and route.call_count == 2


async def test_unsafe_urls_are_blocked(make_provider: MakeProvider) -> None:
    provider = make_provider(AbuseIPDBProvider, abuseipdb_api_key=KEY)
    for url in (
        "https://api.abuseipdb.com.evil.example/api/v2/check",
        "https://internal.example/",
        "http://api.abuseipdb.com/api/v2/check",
    ):
        with pytest.raises(UnsafeURLError):
            await provider.http.get(url)


async def test_results_are_cached(
    make_provider: MakeProvider, fixture_json: Fixture, db: Any
) -> None:
    from ravn.core.cache import Cache

    provider = make_provider(AbuseIPDBProvider, abuseipdb_api_key=KEY)
    provider.cache = Cache(db)
    with respx.mock(assert_all_called=False) as mock:
        route = mock.get(host="api.abuseipdb.com").mock(
            return_value=httpx.Response(200, json=fixture_json("abuseipdb", "malicious"))
        )
        first = await provider.run_lookup(IP, {})
        second = await provider.run_lookup(IP, {})
    assert route.call_count == 1 and not first.cached and second.cached


# --- happy paths ------------------------------------------------------------------------


@respx.mock
async def test_abuseipdb(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    route = respx.get(host="api.abuseipdb.com", path="/api/v2/check")
    route.mock(return_value=httpx.Response(200, json=fixture_json("abuseipdb", "malicious")))
    provider = make_provider(AbuseIPDBProvider, abuseipdb_api_key=KEY)
    finding = await provider.run_lookup(IP, {"max_age_days": 30})
    assert (finding.verdict, finding.score, finding.tlp) == (Verdict.MALICIOUS, 100, TLP.CLEAR)
    request = route.calls.last.request
    assert request.headers["Key"] == KEY
    assert request.url.params["ipAddress"] == "203.0.113.10"
    assert request.url.params["maxAgeInDays"] == "30"
    route.mock(return_value=httpx.Response(200, json=fixture_json("abuseipdb", "harmless")))
    assert (await provider.run_lookup(IP, {})).verdict is Verdict.HARMLESS


async def test_ipinfo(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    provider = make_provider(IPinfoProvider, ipinfo_token=KEY)
    provider._sdk = FakeIPinfoHandler(Details(fixture_json("ipinfo", "lite")))  # type: ignore[attr-defined]
    finding = await provider.run_lookup(IP, {})
    facts = {f.label: f.value for f in finding.facts}
    assert facts["ASN"] == "AS64500" and facts["Network owner"] == "ExampleNet"
    provider._sdk = FakeIPinfoHandler(Details({"ip": IP.value, "bogon": True}))  # type: ignore[attr-defined]
    assert (await provider.run_lookup(IP, {"x": 1})).status == "not_found"


async def test_shodan(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    provider = make_provider(ShodanProvider, shodan_api_key=KEY)
    provider._sdk = FakeShodanClient(fixture_json("shodan", "host"))  # type: ignore[attr-defined]
    finding = await provider.run_lookup(IP, {})
    facts = {f.label: f.value for f in finding.facts}
    assert facts["Open ports"] == "22, 80, 8080" and facts["Known vulnerabilities"] == "2"
    assert finding.verdict is Verdict.SUSPICIOUS  # tagged c2
    # The SDK drops the status code, so an unknown address shows up as a message.
    provider._sdk = FakeShodanClient(  # type: ignore[attr-defined]
        error=shodan.APIError("No information available for that IP.")
    )
    assert (await provider.run_lookup(IP, {"x": 1})).status == "not_found"


@respx.mock
async def test_urlhaus(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    provider = make_provider(URLhausProvider, abusech_auth_key=KEY)
    url_route = respx.post("https://urlhaus-api.abuse.ch/v1/url/").mock(
        return_value=httpx.Response(200, json=fixture_json("abusech_urlhaus", "url"))
    )
    finding = await provider.run_lookup(URL, {})
    assert finding.verdict is Verdict.MALICIOUS and finding.tags == ["elf", "mirai"]
    assert url_route.calls.last.request.headers["Auth-Key"] == KEY
    respx.post("https://urlhaus-api.abuse.ch/v1/host/").mock(
        side_effect=[
            httpx.Response(200, json=fixture_json("abusech_urlhaus", "host")),
            httpx.Response(200, json=fixture_json("abusech_urlhaus", "no_results")),
        ]
    )
    host = await provider.run_lookup(DOMAIN, {})
    assert host.verdict is Verdict.SUSPICIOUS  # hosting malware once is not proof of malice
    assert (await provider.run_lookup(DOMAIN, {"x": 1})).status == "not_found"


@respx.mock
async def test_threatfox_filters_substring_matches(
    make_provider: MakeProvider, fixture_json: Fixture
) -> None:
    respx.post("https://threatfox-api.abuse.ch/api/v1/").mock(
        return_value=httpx.Response(200, json=fixture_json("abusech_threatfox", "search"))
    )
    finding = await make_provider(ThreatFoxProvider, abusech_auth_key=KEY).run_lookup(IP, {})
    facts = {f.label: f.value for f in finding.facts}
    assert facts["Malware"] == "Mirai" and facts["Entries"] == "1"
    assert finding.verdict is Verdict.MALICIOUS


@respx.mock
async def test_malwarebazaar_and_yaraify(
    make_provider: MakeProvider, fixture_json: Fixture
) -> None:
    respx.post("https://mb-api.abuse.ch/api/v1/").mock(
        side_effect=[
            httpx.Response(200, json=fixture_json("abusech_malwarebazaar", "sample")),
            httpx.Response(200, json=fixture_json("abusech_malwarebazaar", "not_found")),
        ]
    )
    bazaar = make_provider(MalwareBazaarProvider, abusech_auth_key=KEY)
    sample = await bazaar.run_lookup(SHA, {})
    assert sample.verdict is Verdict.MALICIOUS and sample.links[0].endswith(f"{SHA.value}/")
    assert (await bazaar.run_lookup(SHA, {"x": 1})).status == "not_found"
    business = make_provider(
        MalwareBazaarProvider, abusech_auth_key=KEY, abusech_malwarebazaar_tier="business"
    )
    assert business.tlp is TLP.AMBER

    respx.post("https://yaraify-api.abuse.ch/api/v1/").mock(
        return_value=httpx.Response(200, json=fixture_json("abusech_yaraify", "lookup"))
    )
    yara = await make_provider(YARAifyProvider, abusech_auth_key=KEY).run_lookup(SHA, {})
    facts = {f.label: f.value for f in yara.facts}
    assert facts["Matching YARA rules"] == "2" and yara.verdict is Verdict.SUSPICIOUS


async def test_otx(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    provider = make_provider(OTXProvider, otx_api_key=KEY)
    provider._sdk = FakeOTXClient(fixture_json("otx", "general"))  # type: ignore[attr-defined]
    finding = await provider.run_lookup(DOMAIN, {})
    assert finding.verdict is Verdict.SUSPICIOUS and "phishing" in finding.tags
    provider._sdk = FakeOTXClient(fixture_json("otx", "empty"))  # type: ignore[attr-defined]
    assert (await provider.run_lookup(DOMAIN, {"x": 1})).status == "not_found"


async def test_virustotal(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    provider = make_provider(VirusTotalProvider, virustotal_api_key=KEY)
    provider._sdk = FakeVTClient(  # type: ignore[attr-defined]
        vt.Object.from_dict(fixture_json("virustotal", "file")["data"])
    )
    finding = await provider.run_lookup(SHA, {})
    assert finding.verdict is Verdict.MALICIOUS and finding.tlp is TLP.GREEN
    assert {f.label: f.value for f in finding.facts}["Detections"] == "40/61"

    provider._sdk = FakeVTClient(  # type: ignore[attr-defined]
        vt.Object.from_dict(fixture_json("virustotal", "domain_clean")["data"])
    )
    assert (await provider.run_lookup(DOMAIN, {})).verdict is Verdict.HARMLESS

    expected = base64.urlsafe_b64encode(URL.value.encode()).decode().rstrip("=")
    assert url_id(URL.value) == expected
    provider._sdk = FakeVTClient(  # type: ignore[attr-defined]
        error=vt.error.APIError("NotFoundError", "not found")
    )
    assert (await provider.run_lookup(URL, {})).status == "not_found"


@respx.mock
@respx.mock
async def test_urlscan_search(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    route = respx.get(host="urlscan.io", path="/api/v1/search/").mock(
        return_value=httpx.Response(200, json=fixture_json("urlscan", "search"))
    )
    finding = await make_provider(URLscanProvider).run_lookup(DOMAIN, {})
    assert route.calls.last.request.url.params["q"] == 'domain:"example.com"'
    assert finding.links == ["https://urlscan.io/result/0b5f6a6e-0000-4000-8000-000000000001/"]


@respx.mock
async def test_urlscan_submit(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    route = respx.post("https://urlscan.io/api/v1/scan").mock(
        return_value=httpx.Response(200, json=fixture_json("urlscan", "submit"))
    )
    finding = (await make_provider(URLscanProvider, urlscan_api_key=KEY).run_submit(URL, {}))[0]
    request = route.calls.last.request
    assert json.loads(request.content) == {"url": URL.value, "visibility": "private"}
    assert request.headers["api-key"] == KEY
    assert finding.status == "ok" and finding.verdict is Verdict.UNKNOWN
    assert {f.label: f.value for f in finding.facts}["Visibility"] == "private"
    assert finding.links == ["https://urlscan.io/result/1c4d5e6f-0000-4000-8000-000000000004/"]

    # Search works without a key, but a scan does not: the message names the variable.
    blocked = (await make_provider(URLscanProvider).run_submit(URL, {}))[0]
    assert blocked.status == "error"
    assert blocked.error is not None and "RAVN_URLSCAN_API_KEY" in blocked.error.message

    # A scan takes a URL; search is what accepts a domain.
    not_a_url = (await make_provider(URLscanProvider, urlscan_api_key=KEY).run_submit(DOMAIN, {}))[
        0
    ]
    assert not_a_url.status == "skipped"


class FakeVTSubmitClient:
    """Stands in for `vt.Client` in the submit pass; the provider only calls these two."""

    def __init__(self, analysis: Any) -> None:
        self.analysis = analysis
        self.urls: list[str] = []
        self.files: list[str] = []

    async def scan_url_async(self, url: str, wait_for_completion: bool = False) -> Any:
        self.urls.append(url)
        return self.analysis

    async def scan_file_async(self, file: Any, wait_for_completion: bool = False) -> Any:
        self.files.append(str(getattr(file, "name", "")))
        return self.analysis


async def test_virustotal_submit_url(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    provider = make_provider(VirusTotalProvider, virustotal_api_key=KEY)
    client = FakeVTSubmitClient(
        vt.Object.from_dict(fixture_json("virustotal", "submit_url")["data"])
    )
    provider._sdk = client  # type: ignore[attr-defined]
    finding = (await provider.run_submit(URL, {}))[0]
    facts = {f.label: f.value for f in finding.facts}
    assert client.urls == [URL.value] and client.files == []
    assert finding.status == "ok" and finding.verdict is Verdict.UNKNOWN
    assert facts["Status"] == "queued"
    expected = base64.urlsafe_b64encode(URL.value.encode()).decode().rstrip("=")
    assert finding.links == [f"https://www.virustotal.com/gui/url/{expected}"]


async def test_virustotal_upload_needs_the_flag(
    make_provider: MakeProvider, fixture_json: Fixture, tmp_path: Path
) -> None:
    analysis = vt.Object.from_dict(fixture_json("virustotal", "submit_file")["data"])
    client = FakeVTSubmitClient(analysis)
    provider = make_provider(VirusTotalProvider, virustotal_api_key=KEY)
    provider._sdk = client  # type: ignore[attr-defined]
    finding = (await provider.run_submit(SHA, {}))[0]
    assert finding.status == "skipped"
    assert finding.error is not None and "RAVN_VIRUSTOTAL_ALLOW_UPLOAD" in finding.error.message
    assert client.files == []  # the sample never left the machine

    allowed = make_provider(
        VirusTotalProvider, virustotal_api_key=KEY, virustotal_allow_upload=True
    )
    allowed._sdk = client  # type: ignore[attr-defined]
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"MZ example payload")
    uploaded = (await allowed.run_submit(SHA, {"path": str(sample)}))[0]
    assert uploaded.status == "ok" and client.files == [str(sample)]
    assert uploaded.links == [f"https://www.virustotal.com/gui/file/{SHA.value}"]
    # The flag alone is not enough: an upload needs the file itself.
    assert (await allowed.run_submit(SHA, {}))[0].status == "skipped"


@respx.mock
@respx.mock
@respx.mock
async def test_vulnerability_sources(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    respx.get(host="services.nvd.nist.gov").mock(
        side_effect=[
            httpx.Response(200, json=fixture_json("nvd", "cve")),
            httpx.Response(200, json=fixture_json("nvd", "none")),
        ]
    )
    nvd = make_provider(NVDProvider)
    finding = await nvd.run_lookup(CVE, {})
    assert {f.label: f.value for f in finding.facts}["CVSS"] == "10.0 CRITICAL (v3.1)"
    assert finding.verdict is Verdict.MALICIOUS  # in KEV
    assert (await nvd.run_lookup(CVE, {"x": 1})).status == "not_found"

    respx.get(host="api.vulncheck.com").mock(
        return_value=httpx.Response(200, json=fixture_json("vulncheck", "kev"))
    )
    vulncheck = await make_provider(VulnCheckProvider, vulncheck_api_key=KEY).run_lookup(CVE, {})
    assert vulncheck.verdict is Verdict.MALICIOUS

    respx.get(host="api.first.org").mock(
        return_value=httpx.Response(200, json=fixture_json("epss", "score"))
    )
    epss = await make_provider(EPSSProvider).run_lookup(CVE, {})
    assert epss.verdict is Verdict.SUSPICIOUS and epss.score == 94

    respx.get(host="www.cisa.gov").mock(
        return_value=httpx.Response(200, json=fixture_json("cisa_kev", "catalog"))
    )
    kev = make_provider(CISAKEVProvider)
    assert (await kev.run_lookup(CVE, {})).verdict is Verdict.MALICIOUS
    other = IoC(type=IoCType.CVE, value="CVE-2000-0001", original="x")
    assert (await kev.run_lookup(other, {})).verdict is Verdict.UNKNOWN


@respx.mock
@respx.mock
async def test_misp_splits_findings_by_tlp(
    make_provider: MakeProvider, fixture_json: Fixture
) -> None:
    route = respx.post("https://misp.example/attributes/restSearch").mock(
        return_value=httpx.Response(200, json=fixture_json("misp", "attributes"))
    )
    provider = make_provider(MISPProvider, misp_url="https://misp.example", misp_api_key=KEY)
    findings = await provider.run(IP, {})
    assert [(f.tlp, f.verdict) for f in findings] == [
        (TLP.GREEN, Verdict.SUSPICIOUS),
        (TLP.AMBER, Verdict.MALICIOUS),
    ]
    assert route.calls.last.request.headers["Authorization"] == KEY
    assert findings[0].links == ["https://misp.example/events/view/11"]


async def test_local_intel_one_finding_per_feed(
    make_provider: MakeProvider, store: IntelStore
) -> None:
    await store.upsert_indicators(
        [
            StoredIndicator(
                feed="partner",
                ioc_type=IoCType.IPV4,
                value=IP.value,
                tlp=TLP.AMBER,
                verdict=Verdict.MALICIOUS,
                label="C2",
            ),
            StoredIndicator(
                feed="osint",
                ioc_type=IoCType.IPV4,
                value=IP.value,
                tlp=TLP.CLEAR,
                verdict=Verdict.SUSPICIOUS,
                label="scanner",
            ),
        ]
    )
    findings = await make_provider(LocalIntelProvider).run(IP, {})
    assert sorted((f.tlp, f.facts[0].value) for f in findings) == [
        (TLP.CLEAR, "osint"),
        (TLP.AMBER, "partner"),
    ]
    other = IoC(type=IoCType.IPV4, value="198.51.100.1", original="x")
    assert [f.status for f in await make_provider(LocalIntelProvider).run(other, {})] == [
        "not_found"
    ]


async def test_attack(make_provider: MakeProvider, store: IntelStore) -> None:
    provider = make_provider(AttackProvider)
    technique = IoC(type=IoCType.ATTACK, value="T1059", original="T1059")
    assert (await provider.run_lookup(technique, {})).status == "error"  # nothing loaded yet
    await store.replace_objects(
        "attack",
        [
            StoredObject(
                feed="attack",
                id="attack-pattern--1",
                type="attack-pattern",
                external_id="T1059",
                name="Command and Scripting Interpreter",
                tlp=TLP.CLEAR,
                payload={
                    "description": "Adversaries may abuse interpreters. (Citation: Example)",
                    "kill_chain_phases": [{"phase_name": "execution"}],
                    "external_references": [
                        {
                            "source_name": "mitre-attack",
                            "external_id": "T1059",
                            "url": "https://attack.mitre.org/techniques/T1059",
                        }
                    ],
                },
            )
        ],
    )
    finding = await provider.run_lookup(technique, {})
    facts = {f.label: f.value for f in finding.facts}
    assert facts["Type"] == "Technique" and facts["Tactics"] == "execution"
    assert "Citation" not in facts["Description"]
    assert finding.links == ["https://attack.mitre.org/techniques/T1059"]


# The credential contract (docs/configuration.md#credentials). A provider is disabled unless
# its credential is set, unless it declares a free tier or needs no credential at all. Adding a
# provider without deciding here fails this test on purpose.
NEEDS_CREDENTIAL: dict[str, str] = {
    "abuseipdb": "RAVN_ABUSEIPDB_API_KEY",
    "abusech_malwarebazaar": "RAVN_ABUSECH_AUTH_KEY",
    "abusech_threatfox": "RAVN_ABUSECH_AUTH_KEY",
    "abusech_urlhaus": "RAVN_ABUSECH_AUTH_KEY",
    "abusech_yaraify": "RAVN_ABUSECH_AUTH_KEY",
    "c99_host2ip": "RAVN_C99_API_KEY",
    "c99_ip2domains": "RAVN_C99_API_KEY",
    "c99_ip_reputation": "RAVN_C99_API_KEY",
    "c99_phone": "RAVN_C99_API_KEY",
    "c99_subdomains": "RAVN_C99_API_KEY",
    "c99_tor": "RAVN_C99_API_KEY",
    "c99_waf": "RAVN_C99_API_KEY",
    "c99_whois": "RAVN_C99_API_KEY",
    "ipinfo": "RAVN_IPINFO_TOKEN",
    "misp": "RAVN_MISP_API_KEY",
    "otx": "RAVN_OTX_API_KEY",
    "shodan": "RAVN_SHODAN_API_KEY",
    "urlquery": "RAVN_URLQUERY_API_KEY",
    "virustotal": "RAVN_VIRUSTOTAL_API_KEY",
    "vulncheck": "RAVN_VULNCHECK_API_KEY",
}
FREE_TIER: dict[str, str] = {
    "nvd": "RAVN_NVD_API_KEY",
    "urlscan": "RAVN_URLSCAN_API_KEY",
}
NO_CREDENTIAL = {"attack", "cisa_kev", "epss", "local_intel"}
# Self-hosted sources also need an address; a key alone does not enable them.
NEEDS_ADDRESS: dict[str, dict[str, str]] = {
    "misp": {"misp_url": "https://misp.example.internal"},
}


def test_every_provider_declares_its_credential(make_provider: MakeProvider) -> None:
    assert set(PROVIDERS) == set(NEEDS_CREDENTIAL) | set(FREE_TIER) | NO_CREDENTIAL
    declared = {**NEEDS_CREDENTIAL, **FREE_TIER}
    for name, env in declared.items():
        assert make_provider(PROVIDERS[name]).credential_env() == env
        assert PROVIDERS[name].free_tier is (name in FREE_TIER)
    for name in NO_CREDENTIAL:
        assert PROVIDERS[name].credential_attr is None
    for name in declared:
        assert bool(PROVIDERS[name].required_settings) is (name in NEEDS_ADDRESS)


@pytest.mark.parametrize(("name", "env"), sorted(NEEDS_CREDENTIAL.items()))
def test_a_missing_credential_disables_the_provider(
    make_provider: MakeProvider, name: str, env: str
) -> None:
    cls = PROVIDERS[name]
    provider = make_provider(cls)
    assert provider.is_configured() is False
    assert env in provider.unconfigured_reason()
    assert env in cls.missing_settings_for(provider.settings)
    attr = cls.credential_attr
    assert attr is not None
    assert make_provider(cls, **{attr: KEY}).is_configured() is (name not in NEEDS_ADDRESS)
    assert make_provider(cls, **{attr: KEY, **NEEDS_ADDRESS.get(name, {})}).is_configured()


@pytest.mark.parametrize("name", sorted(FREE_TIER))
def test_a_free_tier_runs_without_its_key(make_provider: MakeProvider, name: str) -> None:
    provider = make_provider(PROVIDERS[name])
    assert provider.is_configured() is True
    assert provider.missing_settings() == []
    assert provider.credential_env() == FREE_TIER[name]


def test_keyless_providers_are_always_configured(make_provider: MakeProvider) -> None:
    for name in NO_CREDENTIAL:
        assert make_provider(PROVIDERS[name]).is_configured() is True


# --- homogenised edge cases: every provider's not-configured path, overrides, encoding ---

# One valid indicator per type, constructed directly: `parse_ioc` rejects the
# documentation ranges on purpose, so tests build `IoC` objects themselves.
_IOC_BY_TYPE: dict[IoCType, IoC] = {
    IoCType.IPV4: IoC(type=IoCType.IPV4, value="203.0.113.10", original="203.0.113.10"),
    IoCType.IPV6: IoC(type=IoCType.IPV6, value="2606:4700::1", original="2606:4700::1"),
    IoCType.DOMAIN: DOMAIN,
    IoCType.URL: URL,
    IoCType.MD5: IoC(type=IoCType.MD5, value="d41d8cd98f00b204e9800998ecf8427e", original="x"),
    IoCType.SHA1: IoC(
        type=IoCType.SHA1, value="da39a3ee5e6b4b0d3255bfef95601890afd80709", original="x"
    ),
    IoCType.SHA256: SHA,
    IoCType.SHA512: IoC(type=IoCType.SHA512, value="c" * 128, original="x"),
    IoCType.EMAIL: IoC(type=IoCType.EMAIL, value="user@example.com", original="x"),
    IoCType.CVE: CVE,
    IoCType.KB: IoC(type=IoCType.KB, value="KB5034441", original="KB5034441"),
    IoCType.ASN: IoC(type=IoCType.ASN, value="AS15169", original="AS15169"),
    IoCType.BTC: IoC(type=IoCType.BTC, value="1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", original="x"),
    IoCType.ATTACK: IoC(type=IoCType.ATTACK, value="T1059", original="T1059"),
    IoCType.PHONE: PHONE,
    IoCType.TEXT: IoC(type=IoCType.TEXT, value="hello", original="hello"),
}
_TYPE_ORDER = (
    IoCType.IPV4,
    IoCType.IPV6,
    IoCType.DOMAIN,
    IoCType.URL,
    IoCType.SHA256,
    IoCType.SHA512,
    IoCType.SHA1,
    IoCType.MD5,
    IoCType.EMAIL,
    IoCType.CVE,
    IoCType.KB,
    IoCType.ASN,
    IoCType.BTC,
    IoCType.ATTACK,
    IoCType.PHONE,
)


def _ioc_for(cls: type[BaseProvider]) -> IoC:
    for ioc_type in _TYPE_ORDER:
        if ioc_type in cls.ioc_types:
            return _IOC_BY_TYPE[ioc_type]
    return _IOC_BY_TYPE[IoCType.DOMAIN]


@pytest.mark.parametrize("name", sorted(PROVIDERS))
async def test_every_provider_without_its_settings_reports_not_configured(
    make_provider: MakeProvider, name: str
) -> None:
    """FR-ENG-10: no credentials (or no URL) -> never called; the finding names the variable."""
    cls = PROVIDERS[name]
    provider = make_provider(cls)
    missing = cls.missing_settings_for(provider.settings)
    if not missing:
        assert provider.is_configured()  # keyless, free-tier or store-backed sources
        return
    assert provider.is_configured() is False
    reason = provider.unconfigured_reason()
    for env_name in missing:  # already RAVN_-prefixed
        assert env_name in reason
    finding = await provider.run_lookup(_ioc_for(cls), {})
    assert finding.status == "skipped"
    assert finding.error is not None and finding.error.type == ErrorType.NOT_CONFIGURED
    for env_name in missing:
        assert env_name in finding.error.message
    assert KEY not in finding.model_dump_json()


def test_misp_needs_both_a_key_and_a_url(make_provider: MakeProvider) -> None:
    """A self-hosted source is not enabled by its key alone: the address is required too."""
    provider = make_provider(MISPProvider, misp_api_key=KEY)
    assert provider.is_configured() is False
    assert "RAVN_MISP_URL" in provider.unconfigured_reason()
    assert "RAVN_MISP_API_KEY" not in provider.unconfigured_reason()
    both = make_provider(MISPProvider, misp_api_key=KEY, misp_url="https://misp.example")
    assert both.is_configured() is True


def test_providers_disabled_removes_them_from_the_built_registry(
    settings_factory: Any, http_client: httpx.AsyncClient
) -> None:
    settings = settings_factory(abuseipdb_api_key=KEY, providers_disabled="abuseipdb, otx")
    built = build_providers(settings, http_client, cache=None, store=None)
    assert "abuseipdb" not in built  # switched off by name
    assert "otx" not in built
    assert "shodan" in built  # built, but not configured without its key
    assert built["shodan"].is_configured() is False


def test_every_provider_uses_its_default_tlp(make_provider: MakeProvider) -> None:
    """FR-TLP-02: sources use the documented default unless RAVN_<NAME>_TLP overrides it."""
    for name, cls in PROVIDERS.items():
        assert make_provider(cls).tlp is cls.default_tlp, name


def test_a_tlp_override_env_var_changes_the_label_but_only_when_valid(
    make_provider: MakeProvider, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RAVN_ABUSEIPDB_TLP", "TLP:RED")
    assert make_provider(AbuseIPDBProvider, abuseipdb_api_key=KEY).tlp is TLP.RED
    monkeypatch.setenv("RAVN_ABUSEIPDB_TLP", "purple")  # invalid: ignored, default stays
    assert make_provider(AbuseIPDBProvider, abuseipdb_api_key=KEY).tlp is TLP.CLEAR


def test_cache_ttl_and_timeout_overrides_come_from_the_environment(
    make_provider: MakeProvider, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RAVN_ABUSEIPDB_CACHE_TTL", "1h")
    monkeypatch.setenv("RAVN_ABUSEIPDB_TIMEOUT_SECONDS", "3")
    provider = make_provider(AbuseIPDBProvider, abuseipdb_api_key=KEY)
    assert provider.ttl == timedelta(hours=1)
    assert provider.timeout == 3.0
    monkeypatch.setenv("RAVN_ABUSEIPDB_CACHE_TTL", "soon")  # invalid: ignored
    monkeypatch.setenv("RAVN_ABUSEIPDB_TIMEOUT_SECONDS", "fast")  # invalid: ignored
    fallback = make_provider(AbuseIPDBProvider, abuseipdb_api_key=KEY)
    assert fallback.ttl == AbuseIPDBProvider.cache_ttl
    assert fallback.timeout == provider.settings.provider_timeout_seconds


@respx.mock
async def test_the_ioc_is_percent_encoded_in_the_request_query(
    make_provider: MakeProvider, fixture_json: Fixture
) -> None:
    """An IPv6 indicator in a query parameter goes out percent-encoded (`:` -> %3A)."""
    route = respx.get(host="api.abuseipdb.com", path="/api/v2/check").mock(
        return_value=httpx.Response(200, json=fixture_json("abuseipdb", "malicious"))
    )
    v6 = _IOC_BY_TYPE[IoCType.IPV6]
    finding = await make_provider(AbuseIPDBProvider, abuseipdb_api_key=KEY).run_lookup(v6, {})
    assert finding.status == "ok"
    raw = str(route.calls.last.request.url)
    assert "ipAddress=2606%3A4700%3A%3A1" in raw
    assert (
        route.calls.last.request.url.params["ipAddress"] == "2606:4700::1"
    )  # decoded by the source


async def test_the_ioc_is_percent_encoded_in_the_request_path(
    make_provider: MakeProvider, fixture_json: Fixture
) -> None:
    """VirusTotal puts the object id in the request path, percent-encoded (`safe=""`)."""
    provider = make_provider(VirusTotalProvider, virustotal_api_key=KEY)
    captured: list[str] = []

    class _Capturing:
        async def get_object_async(self, path: str) -> Any:
            captured.append(path)
            return vt.Object.from_dict(fixture_json("virustotal", "file")["data"])

        async def close_async(self) -> None:
            return None

    provider._sdk = _Capturing()  # type: ignore[attr-defined]
    tricky = IoC(type=IoCType.URL, value="http://example.com/a b?q=1&x=/y", original="x")
    await provider.run_lookup(tricky, {})
    expected = quote(url_id(tricky.value), safe="")
    assert captured == [f"/urls/{expected}"]
    assert "?" not in captured[0] and " " not in captured[0] and "/y" not in captured[0]


@respx.mock
async def test_a_lookup_never_sends_a_state_changing_request(
    make_provider: MakeProvider, fixture_json: Fixture
) -> None:
    """FR-ENG-06: on a submit-capable source `lookup()` only reads; the search is a GET."""
    search = respx.get(host="urlscan.io", path="/api/v1/search/").mock(
        return_value=httpx.Response(200, json=fixture_json("urlscan", "search"))
    )
    submit_route = respx.post(host="urlscan.io").mock(return_value=httpx.Response(200, json={}))
    finding = await make_provider(URLscanProvider, urlscan_api_key=KEY).run_lookup(DOMAIN, {})
    assert finding.status == "ok" and search.called and not submit_route.called
