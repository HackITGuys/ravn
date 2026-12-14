"""urlquery.net provider: the search expression, the verdict mapping and the failure modes.

The source answers with one envelope for every report, so these tests pin down which report
the provider keeps, how its alerts become a verdict, and what it does with a body it cannot
read (FR-ENG-03/09, NFR-SEC-01/02).
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import respx

from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider
from ravn.providers.urlquery import URLqueryProvider

KEY = "test-urlquery-key-1234"
URL = IoC(type=IoCType.URL, value="https://example.com/login", original="x")
SEARCH_PATH = "/public/v2/reports/search"

MakeProvider = Callable[..., BaseProvider]
Fixture = Callable[[str, str], Any]


def _facts(finding: Finding) -> dict[str, str]:
    return {f.label: f.value for f in finding.facts}


def _search_route(case: Any) -> respx.Route:
    return respx.get(host="api.urlquery.net", path=SEARCH_PATH).mock(
        return_value=httpx.Response(200, json=case)
    )


@respx.mock
async def test_report_with_detections(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    case = fixture_json("urlquery", "report_malicious")
    route = _search_route(case)
    finding = await make_provider(URLqueryProvider, urlquery_api_key=KEY).run_lookup(URL, {})

    # The entire original response is stored (ADR-0017); the output trims it, not here.
    assert finding.raw == case

    request = route.calls.last.request
    assert request.url.params["query"] == 'url.addr:"example.com/login"'
    assert request.headers["x-apikey"] == KEY
    assert KEY not in finding.model_dump_json()  # never in a finding, never in an error

    assert finding.verdict is Verdict.MALICIOUS and finding.tlp is TLP.GREEN
    facts = _facts(finding)
    assert facts["Alerts"] == "3"
    assert facts["urlquery alerts"] == "1"
    assert facts["IDS alerts"] == "1"
    assert facts["Analyzer alerts"] == "1"
    assert facts["Matching reports"] == "1"
    assert facts["Report date"] == "2026-10-01"
    assert facts["Page title"] == "Sign in"
    assert facts["Final URL"] == "https://example.com/login"
    assert facts["Server IP"] == "203.0.113.10"
    assert facts["Country"] == "Norway"
    assert finding.tags == ["phishing"]
    assert finding.links == ["https://urlquery.net/report/0b5f6a6e-0000-4000-8000-000000000002"]


@respx.mock
async def test_report_without_alerts_is_not_a_verdict(
    make_provider: MakeProvider, fixture_json: Fixture
) -> None:
    _search_route(fixture_json("urlquery", "report_clean"))
    finding = await make_provider(URLqueryProvider, urlquery_api_key=KEY).run_lookup(URL, {})
    assert finding.status == "ok"
    assert finding.verdict is Verdict.UNKNOWN  # no alerts is not evidence of being harmless
    assert _facts(finding)["Alerts"] == "0"
    assert finding.tags == []


@respx.mock
async def test_no_report_is_not_found(make_provider: MakeProvider, fixture_json: Fixture) -> None:
    case = fixture_json("urlquery", "no_report")
    _search_route(case)
    finding = await make_provider(URLqueryProvider, urlquery_api_key=KEY).run_lookup(URL, {})
    assert finding.status == "not_found"
    assert finding.raw == case  # the entire original response, not a summary of it


@respx.mock
async def test_a_report_for_another_url_is_not_a_match(
    make_provider: MakeProvider, fixture_json: Fixture
) -> None:
    # The search may answer with a near miss; only the report for our own URL counts.
    _search_route(fixture_json("urlquery", "report_malicious"))
    provider = make_provider(URLqueryProvider, urlquery_api_key=KEY)
    other_path = IoC(type=IoCType.URL, value="https://example.com/other", original="x")
    assert (await provider.run_lookup(other_path, {})).status == "not_found"
    other_scheme = IoC(type=IoCType.URL, value="http://example.com/login", original="x")
    assert (await provider.run_lookup(other_scheme, {})).status == "not_found"
    # A trailing slash does not make it a different page.
    trailing = IoC(type=IoCType.URL, value="https://example.com/login/", original="x")
    assert (await provider.run_lookup(trailing, {})).status == "ok"


@respx.mock
async def test_the_search_value_is_escaped(make_provider: MakeProvider) -> None:
    route = _search_route({"success": True, "data": {"items": [], "page": {"total_hits": 0}}})
    awkward = IoC(type=IoCType.URL, value='https://example.com/login?next="a\\b"', original="x")
    await make_provider(URLqueryProvider, urlquery_api_key=KEY).run_lookup(awkward, {})
    assert route.calls.last.request.url.params["query"] == (
        'url.addr:"example.com/login?next=\\"a\\\\b\\""'
    )


@respx.mock
async def test_a_clean_blocklist_answer_is_not_suspicious(make_provider: MakeProvider) -> None:
    # A blocklist that does not list the URL still counts as an alert, with severity `none`.
    _search_route(
        {
            "success": True,
            "data": {
                "items": [
                    {
                        "report_id": "0b5f6a6e-0000-4000-8000-000000000005",
                        "date": "2026-10-02T09:00:00Z",
                        "url": {"schema": "https", "addr": "example.com/login"},
                        "detection": {
                            "ids": [],
                            "urlquery": [],
                            "analyzer": [{"sensor_name": "example-blocklist", "severity": "none"}],
                        },
                    }
                ],
                "page": {"total_hits": 1},
            },
        }
    )
    finding = await make_provider(URLqueryProvider, urlquery_api_key=KEY).run_lookup(URL, {})
    assert finding.status == "ok" and finding.verdict is Verdict.UNKNOWN
    assert _facts(finding)["Alerts"] == "1"


@respx.mock
async def test_a_malformed_body_is_an_error(
    make_provider: MakeProvider, fixture_json: Fixture
) -> None:
    _search_route(fixture_json("urlquery", "malformed"))
    finding = await make_provider(URLqueryProvider, urlquery_api_key=KEY).run_lookup(URL, {})
    assert finding.status == "error" and finding.error is not None


@respx.mock
async def test_a_refused_request_names_the_vendor_code(make_provider: MakeProvider) -> None:
    _search_route(
        {
            "success": False,
            "error": {"http_code": 400, "error": "BAD_REQUEST", "message": "query is invalid"},
        }
    )
    finding = await make_provider(URLqueryProvider, urlquery_api_key=KEY).run_lookup(URL, {})
    assert finding.status == "error"
    assert finding.error is not None and "BAD_REQUEST" in finding.error.message


@respx.mock
async def test_a_404_is_not_found(make_provider: MakeProvider) -> None:
    respx.get(host="api.urlquery.net", path=SEARCH_PATH).mock(
        return_value=httpx.Response(404, json={"success": False})
    )
    finding = await make_provider(URLqueryProvider, urlquery_api_key=KEY).run_lookup(URL, {})
    assert finding.status == "not_found"


async def test_the_key_is_required(make_provider: MakeProvider) -> None:
    provider = make_provider(URLqueryProvider)
    assert provider.is_configured() is False
    finding = await provider.run_lookup(URL, {})
    assert finding.status == "skipped"
    assert finding.error is not None and "RAVN_URLQUERY_API_KEY" in finding.error.message
    assert finding.error.type == "not_configured"


async def test_only_urls_are_asked_about(make_provider: MakeProvider) -> None:
    provider = make_provider(URLqueryProvider, urlquery_api_key=KEY)
    assert provider.ioc_types == frozenset({IoCType.URL})
    assert provider.base_urls == ("https://api.urlquery.net/public/v2/",)
    assert not provider.supports(IoCType.DOMAIN)
    assert provider.supports_submit is False  # Ravn reads reports, it never submits a URL
