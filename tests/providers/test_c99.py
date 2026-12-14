"""c99.nl providers: endpoint mapping, error textures and response parsing (FR-ENG-03/09).

c99 answers HTTP 200 for most failures, so these tests pin down the mapping from a body to an
error, a not-found or a set of facts/tags.
"""

from __future__ import annotations

from collections.abc import Callable

import httpx
import pytest
import respx

from ravn.core.models import IoC, IoCType, Verdict
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider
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

KEY = "test-c99-key-1234"
IP = IoC(type=IoCType.IPV4, value="203.0.113.10", original="203.0.113.10")
DOMAIN = IoC(type=IoCType.DOMAIN, value="example.com", original="example.com")
URL = IoC(type=IoCType.URL, value="https://example.com/login", original="x")
PHONE = IoC(type=IoCType.PHONE, value="+31612345678", original="+31 6 1234 5678")

MakeProvider = Callable[..., BaseProvider]
Fixture = Callable[[str, str], object]


def _facts(finding: object) -> dict[str, str]:
    return {f.label: f.value for f in finding.facts}  # type: ignore[attr-defined]


@respx.mock
async def test_subdomains(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    route = respx.get(host="api.c99.nl", path="/subdomainfinder").mock(
        return_value=httpx.Response(200, json=fixture_json("c99_subdomains", "found"))
    )
    finding = await make_provider(SubdomainProvider, c99_api_key=KEY).run_lookup(DOMAIN, {})
    assert _facts(finding) == {"Subdomains": "3"}
    assert finding.tags == ["www.example.com", "mail.example.com", "dev.example.com"]
    params = route.calls.last.request.url.params
    assert params["domain"] == "example.com" and params["key"] == KEY and params["json"] == "1"
    assert KEY not in finding.model_dump_json()


@respx.mock
async def test_whois(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    respx.get(host="api.c99.nl", path="/whois").mock(
        return_value=httpx.Response(200, json=fixture_json("c99_whois", "domain"))
    )
    finding = await make_provider(WhoisProvider, c99_api_key=KEY).run_lookup(DOMAIN, {})
    facts = _facts(finding)
    assert facts["Registrar"] == "Example Registrar, Inc."
    assert facts["Expires"] == "2027-08-13"
    assert facts["Name servers"] == "a.iana-servers.net, b.iana-servers.net"


@respx.mock
async def test_ip_reputation_listed(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    respx.get(host="api.c99.nl", path="/ipreputation").mock(
        return_value=httpx.Response(200, json=fixture_json("c99_ip_reputation", "listed"))
    )
    finding = await make_provider(IPReputationProvider, c99_api_key=KEY).run_lookup(IP, {})
    assert finding.verdict is Verdict.SUSPICIOUS
    assert _facts(finding)["Listed by"] == "2"
    assert finding.tags == ["Example Blocklist", "Another Blocklist"]


@respx.mock
async def test_ip_reputation_clean(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    respx.get(host="api.c99.nl", path="/ipreputation").mock(
        return_value=httpx.Response(200, json=fixture_json("c99_ip_reputation", "clean"))
    )
    finding = await make_provider(IPReputationProvider, c99_api_key=KEY).run_lookup(IP, {})
    assert finding.verdict is Verdict.UNKNOWN and finding.tags == []


@respx.mock
async def test_phone_lookup_is_personal_data(make_provider: MakeProvider) -> None:
    route = respx.get(host="api.c99.nl", path="/phonelookup").mock(
        return_value=httpx.Response(200, text="Country: Netherlands\nCarrier: KPN\nValid: yes")
    )
    finding = await make_provider(PhoneProvider, c99_api_key=KEY).run_lookup(PHONE, {})
    assert _facts(finding) == {"Country": "Netherlands", "Carrier": "KPN", "Valid": "yes"}
    assert finding.tlp is TLP.AMBER  # personal data
    assert route.calls.last.request.url.params["number"] == "+31612345678"


@respx.mock
async def test_waf_detected(make_provider: MakeProvider) -> None:
    respx.get(host="api.c99.nl", path="/firewalldetector").mock(
        return_value=httpx.Response(200, text="Cloudflare")
    )
    finding = await make_provider(WAFProvider, c99_api_key=KEY).run_lookup(URL, {})
    assert _facts(finding)["Firewall"] == "Cloudflare"


@respx.mock
async def test_waf_none(make_provider: MakeProvider) -> None:
    respx.get(host="api.c99.nl", path="/firewalldetector").mock(
        return_value=httpx.Response(200, text="No firewall detected.")
    )
    finding = await make_provider(WAFProvider, c99_api_key=KEY).run_lookup(URL, {})
    assert "No firewall" in _facts(finding)["Firewall"]
    # The entire original body is stored even when there is nothing to report (ADR-0017).
    assert finding.raw == {"body": "No firewall detected."}


@respx.mock
async def test_host_to_ip(make_provider: MakeProvider) -> None:
    respx.get(host="api.c99.nl", path="/host2ip").mock(
        return_value=httpx.Response(200, text="203.0.113.10\n198.51.100.7\n")
    )
    finding = await make_provider(HostToIPProvider, c99_api_key=KEY).run_lookup(DOMAIN, {})
    assert _facts(finding)["IP addresses"] == "203.0.113.10, 198.51.100.7"


@respx.mock
async def test_ip_to_domains(make_provider: MakeProvider) -> None:
    respx.get(host="api.c99.nl", path="/ip2domains").mock(
        return_value=httpx.Response(200, text="example.com\nexample.net\n")
    )
    finding = await make_provider(IPToDomainsProvider, c99_api_key=KEY).run_lookup(IP, {})
    assert _facts(finding)["Domains"] == "2"
    assert finding.tags == ["example.com", "example.net"]


@respx.mock
@pytest.mark.parametrize(
    ("body", "expected"),
    [
        ("Yes, 203.0.113.10 is a Tor exit node", "yes"),
        ("No", "no"),
    ],
)
async def test_tor_checker(make_provider: MakeProvider, body: str, expected: str) -> None:
    respx.get(host="api.c99.nl", path="/torchecker").mock(
        return_value=httpx.Response(200, text=body)
    )
    finding = await make_provider(TorCheckerProvider, c99_api_key=KEY).run_lookup(IP, {})
    assert _facts(finding)["Tor exit node"] == expected
    assert finding.verdict is (Verdict.SUSPICIOUS if expected == "yes" else Verdict.UNKNOWN)


@respx.mock
async def test_http_200_error_text_becomes_an_error(make_provider: MakeProvider) -> None:
    respx.get(host="api.c99.nl", path="/whois").mock(
        return_value=httpx.Response(200, text="API key does not exist.")
    )
    finding = await make_provider(WhoisProvider, c99_api_key=KEY).run_lookup(DOMAIN, {})
    assert finding.status == "error" and finding.error is not None
    assert finding.error.type == "provider" and "api key" in finding.error.message


@respx.mock
async def test_json_error_body_becomes_an_error(make_provider: MakeProvider) -> None:
    respx.get(host="api.c99.nl", path="/ipreputation").mock(
        return_value=httpx.Response(
            200, json={"success": False, "error": "No IP or host filled in!"}
        )
    )
    finding = await make_provider(IPReputationProvider, c99_api_key=KEY).run_lookup(IP, {})
    assert finding.status == "error" and finding.error is not None


@respx.mock
async def test_no_results_is_not_found(make_provider: MakeProvider) -> None:
    respx.get(host="api.c99.nl", path="/subdomainfinder").mock(
        return_value=httpx.Response(200, text="No results found.")
    )
    finding = await make_provider(SubdomainProvider, c99_api_key=KEY).run_lookup(DOMAIN, {})
    assert finding.status == "not_found"


def test_every_c99_provider_needs_the_key(make_provider: MakeProvider) -> None:
    for cls in (
        SubdomainProvider,
        IPReputationProvider,
        PhoneProvider,
        WAFProvider,
        HostToIPProvider,
        IPToDomainsProvider,
        WhoisProvider,
        TorCheckerProvider,
    ):
        assert make_provider(cls).is_configured() is False
        assert make_provider(cls, c99_api_key=KEY).is_configured() is True
