"""Provider behaviour against synthesised fixtures (FR-ENG-03/09/10, NFR-SEC-01/02).

Every HTTP provider runs through the same failure modes; each also has a happy-path test.
"""

from __future__ import annotations

import base64
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx

from ravn.core.models import IoC, IoCType, Verdict
from ravn.intel.store import IntelStore, StoredIndicator, StoredObject
from ravn.intel.tlp import TLP
from ravn.providers import PROVIDERS
from ravn.providers.abusech import (
    MalwareBazaarProvider,
    ThreatFoxProvider,
    URLhausProvider,
    YARAifyProvider,
)
from ravn.providers.abuseipdb import AbuseIPDBProvider
from ravn.providers.base import BaseProvider, UnsafeURLError
from ravn.providers.circl_hashlookup import CIRCLHashlookupProvider
from ravn.providers.crtsh import CrtShProvider
from ravn.providers.datasets import CloudRangesProvider, TorExitsProvider
from ravn.providers.greynoise import GreyNoiseProvider
from ravn.providers.ipinfo import IPinfoProvider
from ravn.providers.local import AttackProvider, LocalIntelProvider
from ravn.providers.misp import MISPProvider
from ravn.providers.otx import OTXProvider
from ravn.providers.rdap import RDAPProvider
from ravn.providers.shodan import ShodanProvider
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

MakeProvider = Callable[..., BaseProvider]
Fixture = Callable[[str, str], Any]

HTTP_CASES: list[tuple[type[BaseProvider], IoC, dict[str, Any]]] = [
    (AbuseIPDBProvider, IP, {"abuseipdb_api_key": KEY}),
    (GreyNoiseProvider, IP, {"greynoise_api_key": KEY}),
    (IPinfoProvider, IP, {"ipinfo_token": KEY}),
    (ShodanProvider, IP, {"shodan_api_key": KEY}),
    (URLhausProvider, URL, {"abusech_auth_key": KEY}),
    (ThreatFoxProvider, IP, {"abusech_auth_key": KEY}),
    (MalwareBazaarProvider, SHA, {"abusech_auth_key": KEY}),
    (YARAifyProvider, SHA, {"abusech_auth_key": KEY}),
    (OTXProvider, DOMAIN, {"otx_api_key": KEY}),
    (MISPProvider, IP, {"misp_url": "https://misp.example", "misp_api_key": KEY}),
    (RDAPProvider, DOMAIN, {}),
    (CrtShProvider, DOMAIN, {}),
    (URLscanProvider, DOMAIN, {"urlscan_api_key": KEY}),
    (VirusTotalProvider, SHA, {"virustotal_api_key": KEY}),
    (CIRCLHashlookupProvider, SHA, {}),
    (NVDProvider, CVE, {"nvd_api_key": KEY}),
    (VulnCheckProvider, CVE, {"vulncheck_api_key": KEY}),
    (EPSSProvider, CVE, {}),
    (CISAKEVProvider, CVE, {}),
    (TorExitsProvider, IP, {}),
    (CloudRangesProvider, IP, {}),
]
_IDS = [cls.name for cls, _, _ in HTTP_CASES]


def test_every_http_provider_is_covered() -> None:
    covered = {cls for cls, _, _ in HTTP_CASES} | {LocalIntelProvider, AttackProvider}
    assert covered == set(PROVIDERS.values())


@pytest.mark.parametrize(("cls", "ioc", "settings"), HTTP_CASES, ids=_IDS)
@respx.mock
async def test_auth_error_is_reported_without_secrets(
    make_provider: MakeProvider, cls: type[BaseProvider], ioc: IoC, settings: dict[str, Any]
) -> None:
    respx.route().mock(return_value=httpx.Response(401, json={"error": f"bad key {KEY}"}))
    finding = await make_provider(cls, **settings).run_lookup(ioc, {})
    assert finding.status == "error"
    assert KEY not in finding.model_dump_json()


@pytest.mark.parametrize(("cls", "ioc", "settings"), HTTP_CASES, ids=_IDS)
@respx.mock
async def test_server_errors_are_retried_then_reported(
    make_provider: MakeProvider, cls: type[BaseProvider], ioc: IoC, settings: dict[str, Any]
) -> None:
    route = respx.route().mock(return_value=httpx.Response(503))
    finding = await make_provider(cls, **settings).run_lookup(ioc, {})
    assert finding.status == "error"
    assert route.call_count >= 3  # first try + 2 retries


@pytest.mark.parametrize(("cls", "ioc", "settings"), HTTP_CASES, ids=_IDS)
@respx.mock
async def test_timeouts(
    make_provider: MakeProvider, cls: type[BaseProvider], ioc: IoC, settings: dict[str, Any]
) -> None:
    respx.route().mock(side_effect=httpx.ConnectTimeout("timed out"))
    finding = await make_provider(cls, **settings).run_lookup(ioc, {})
    assert finding.status == "timeout"


@pytest.mark.parametrize(
    ("cls", "ioc", "settings"),
    [c for c in HTTP_CASES if c[0] is not TorExitsProvider],
    ids=[i for i in _IDS if i != "tor_exits"],
)
@respx.mock
async def test_malformed_responses(
    make_provider: MakeProvider, cls: type[BaseProvider], ioc: IoC, settings: dict[str, Any]
) -> None:
    respx.route().mock(return_value=httpx.Response(200, text="<html>maintenance</html>"))
    finding = await make_provider(cls, **settings).run_lookup(ioc, {})
    assert finding.status == "error"


@pytest.mark.parametrize(
    ("cls", "ioc"),
    [
        (cls, ioc)
        for cls, ioc, settings in HTTP_CASES
        if settings and cls not in (GreyNoiseProvider, URLscanProvider, NVDProvider)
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


@respx.mock
async def test_greynoise(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    route = respx.get("https://api.greynoise.io/v3/community/203.0.113.10")
    provider = make_provider(GreyNoiseProvider)
    route.mock(return_value=httpx.Response(200, json=fixture_json("greynoise", "malicious")))
    assert (await provider.run_lookup(IP, {})).verdict is Verdict.MALICIOUS
    assert "key" not in route.calls.last.request.headers  # works without a key
    route.mock(return_value=httpx.Response(200, json=fixture_json("greynoise", "riot")))
    assert (await provider.run_lookup(IP, {})).verdict is Verdict.HARMLESS
    route.mock(return_value=httpx.Response(404, json=fixture_json("greynoise", "not_observed")))
    assert (await provider.run_lookup(IP, {})).status == "not_found"


@respx.mock
async def test_ipinfo(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    route = respx.get("https://api.ipinfo.io/lite/203.0.113.10").mock(
        return_value=httpx.Response(200, json=fixture_json("ipinfo", "lite"))
    )
    finding = await make_provider(IPinfoProvider, ipinfo_token=KEY).run_lookup(IP, {})
    assert {f.label: f.value for f in finding.facts}["ASN"] == "AS64500"
    assert route.calls.last.request.headers["Authorization"] == f"Bearer {KEY}"


@respx.mock
async def test_shodan(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    respx.get(host="api.shodan.io", path="/shodan/host/203.0.113.10").mock(
        return_value=httpx.Response(200, json=fixture_json("shodan", "host"))
    )
    finding = await make_provider(ShodanProvider, shodan_api_key=KEY).run_lookup(IP, {})
    facts = {f.label: f.value for f in finding.facts}
    assert facts["Open ports"] == "22, 80, 8080" and facts["Known vulnerabilities"] == "2"
    assert finding.verdict is Verdict.SUSPICIOUS  # tagged c2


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


@respx.mock
async def test_otx(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    route = respx.get("https://otx.alienvault.com/api/v1/indicators/domain/example.com/general")
    route.mock(return_value=httpx.Response(200, json=fixture_json("otx", "general")))
    provider = make_provider(OTXProvider, otx_api_key=KEY)
    finding = await provider.run_lookup(DOMAIN, {})
    assert finding.verdict is Verdict.SUSPICIOUS and "phishing" in finding.tags
    route.mock(return_value=httpx.Response(200, json=fixture_json("otx", "empty")))
    assert (await provider.run_lookup(DOMAIN, {"x": 1})).status == "not_found"


@respx.mock
async def test_virustotal(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    provider = make_provider(VirusTotalProvider, virustotal_api_key=KEY)
    respx.get(f"https://www.virustotal.com/api/v3/files/{SHA.value}").mock(
        return_value=httpx.Response(200, json=fixture_json("virustotal", "file"))
    )
    finding = await provider.run_lookup(SHA, {})
    assert finding.verdict is Verdict.MALICIOUS and finding.tlp is TLP.GREEN
    assert {f.label: f.value for f in finding.facts}["Detections"] == "40/61"

    respx.get("https://www.virustotal.com/api/v3/domains/example.com").mock(
        return_value=httpx.Response(200, json=fixture_json("virustotal", "domain_clean"))
    )
    assert (await provider.run_lookup(DOMAIN, {})).verdict is Verdict.HARMLESS

    expected = base64.urlsafe_b64encode(URL.value.encode()).decode().rstrip("=")
    assert url_id(URL.value) == expected
    respx.get(f"https://www.virustotal.com/api/v3/urls/{expected}").mock(
        return_value=httpx.Response(404)
    )
    assert (await provider.run_lookup(URL, {})).status == "not_found"


@respx.mock
async def test_circl_hashlookup(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    route = respx.get(f"https://hashlookup.circl.lu/lookup/sha256/{SHA.value}")
    provider = make_provider(CIRCLHashlookupProvider)
    route.mock(return_value=httpx.Response(200, json=fixture_json("circl_hashlookup", "known")))
    assert (await provider.run_lookup(SHA, {})).verdict is Verdict.HARMLESS
    route.mock(return_value=httpx.Response(404, json={"message": "Non existing"}))
    assert (await provider.run_lookup(SHA, {"x": 1})).status == "not_found"


@respx.mock
async def test_urlscan_search(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    route = respx.get(host="urlscan.io", path="/api/v1/search/").mock(
        return_value=httpx.Response(200, json=fixture_json("urlscan", "search"))
    )
    finding = await make_provider(URLscanProvider).run_lookup(DOMAIN, {})
    assert route.calls.last.request.url.params["q"] == 'domain:"example.com"'
    assert finding.links == ["https://urlscan.io/result/0b5f6a6e-0000-4000-8000-000000000001/"]


def _rdap_bootstrap(fixture_json: Fixture) -> None:
    for kind in ("dns", "ipv4", "ipv6", "asn"):
        respx.get(f"https://data.iana.org/rdap/{kind}.json").mock(
            return_value=httpx.Response(200, json=fixture_json("rdap", kind))
        )


@respx.mock
async def test_rdap(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    _rdap_bootstrap(fixture_json)
    route = respx.get("https://rdap.registry.example/com/v1/domain/example.com")
    route.mock(return_value=httpx.Response(200, json=fixture_json("rdap", "domain")))
    provider = make_provider(RDAPProvider)
    facts = {f.label: f.value for f in (await provider.run_lookup(DOMAIN, {})).facts}
    assert facts["Registrar"] == "Example Registrar, Inc."
    assert facts["Abuse contact"] == "abuse@registrar.example"
    assert "http://insecure.registry.example/" not in provider.http.base_urls

    recent = (datetime.now(UTC) - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ")
    new = {
        "ldhName": "example.com",
        "events": [{"eventAction": "registration", "eventDate": recent}],
    }
    route.mock(return_value=httpx.Response(200, json=new))
    assert (await provider.run_lookup(DOMAIN, {"x": 1})).verdict is Verdict.SUSPICIOUS

    org = IoC(type=IoCType.DOMAIN, value="example.org", original="x")
    assert (await provider.run_lookup(org, {})).status == "error"  # only an http:// server


@respx.mock
async def test_crtsh(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    route = respx.get(host="crt.sh").mock(
        return_value=httpx.Response(200, json=fixture_json("crtsh", "certs"))
    )
    finding = await make_provider(CrtShProvider).run_lookup(DOMAIN, {})
    facts = {f.label: f.value for f in finding.facts}
    assert facts["Names"] == "3" and facts["Issuers"] == "Example CA, Other CA"
    assert route.calls.last.request.url.params["q"] == "%.example.com"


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
async def test_datasets(make_provider: MakeProvider) -> None:
    respx.get("https://check.torproject.org/torbulkexitlist").mock(
        return_value=httpx.Response(200, text="203.0.113.10\n198.51.100.7\nnot-an-ip\n")
    )
    tor = make_provider(TorExitsProvider)
    assert (await tor.run_lookup(IP, {})).facts[0].value == "yes"

    respx.get("https://ip-ranges.amazonaws.com/ip-ranges.json").mock(
        return_value=httpx.Response(
            200,
            json={
                "prefixes": [
                    {"ip_prefix": "203.0.113.0/24", "region": "eu-north-1", "service": "AMAZON"},
                    {"ip_prefix": "203.0.113.0/24", "region": "eu-north-1", "service": "EC2"},
                ],
                "ipv6_prefixes": [],
            },
        )
    )
    respx.get("https://www.gstatic.com/ipranges/cloud.json").mock(return_value=httpx.Response(503))
    respx.get(host="www.cloudflare.com").mock(
        return_value=httpx.Response(200, text="198.51.100.0/24\n")
    )
    cloud = make_provider(CloudRangesProvider)
    facts = {f.label: f.value for f in (await cloud.run_lookup(IP, {})).facts}
    assert facts == {
        "Cloud provider": "AWS",
        "Service": "EC2",
        "Region": "eu-north-1",
        "Network": "203.0.113.0/24",
    }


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
