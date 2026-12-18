"""Centralised providers (ADR-0028): config loading, key custody, queries, aggregation, caching."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
import respx

from ravn.core.engine import Engine
from ravn.core.models import IoC, IoCType, Request, Verdict
from ravn.core.providers import (
    ProviderError,
    load_providers,
    validate_providers,
)
from ravn.logging import REDACTOR
from ravn.services import Services, build_services

REPO = Path(__file__).resolve().parents[2]

PROVIDER_YAML = """
name: testprov
description: "test provider"
base_url: "https://prov.example.com"
accepts: [ipv4]
auth_header: "X-API-Key"
key_env: "RAVN_PROVIDER_TESTPROV_API_KEY"
path_template: "/check/{value}"
verdict_path: "verdict"
verdict_map:
  malicious: malicious
  suspicious: suspicious
  clean: harmless
timeout_seconds: 5
"""


@pytest.fixture
def providers_dir(tmp_path: Path) -> Path:
    d = tmp_path / "providers"
    d.mkdir()
    (d / "testprov.yaml").write_text(PROVIDER_YAML, encoding="utf-8")
    return d


@pytest.fixture
def prov_services(
    settings_factory, db, fake_redis, providers_dir, monkeypatch: pytest.MonkeyPatch
) -> Services:
    monkeypatch.setenv("RAVN_PROVIDER_TESTPROV_API_KEY", "secret-provider-key-123")
    settings = settings_factory(providers_dir=providers_dir)
    return build_services(settings, database=db, redis_client=fake_redis)


def test_builtin_providers_load() -> None:
    providers = load_providers([REPO / "providers"])
    names = {p.name for p in providers}
    # the shipped services (ADR-0028); MISP, FreshRSS, CIRCL and Mnemonic are deliberately NOT
    # providers — feed sources / removed
    assert {
        "example",
        "abuseipdb",
        "ipinfo",
        "shodan",
        "criminalip",
        "c99",
        "urlscan",
        "urlquery",
        "virustotal",
        "abusech",
        "malwarebazaar",
        "malpedia",
        "nvd",
        "vulncheck",
        "github",
        "dependencytrack",
        "otx",
        "hibp",
        "certsh",
        "caa",
        "ctlogs",
    } <= names
    assert not names & {"misp", "freshrss", "circl", "mnemonic"}
    # structural problems only; an unset base_url_env/key is normal "not_configured", not fatal
    assert validate_providers(providers) == []
    ipv4_names = [p.name for p in providers.for_type(IoCType.IPV4)]
    assert ipv4_names == sorted(ipv4_names)  # stable name order


def test_provider_base_url_xor_env(tmp_path: Path) -> None:
    both = PROVIDER_YAML + 'base_url_env: "RAVN_PROVIDER_TESTPROV_URL"\n'
    (tmp_path / "both.yaml").write_text(both, encoding="utf-8")
    with pytest.raises(ProviderError, match="base_url or base_url_env"):
        load_providers([tmp_path])
    neither = PROVIDER_YAML.replace('base_url: "https://prov.example.com"\n', "")
    (tmp_path / "neither.yaml").write_text(neither, encoding="utf-8")
    with pytest.raises(ProviderError, match="base_url or base_url_env"):
        load_providers([tmp_path])


def test_provider_post_requires_body(tmp_path: Path) -> None:
    (tmp_path / "nobody.yaml").write_text(PROVIDER_YAML + "method: POST\n", encoding="utf-8")
    with pytest.raises(ProviderError, match="body_json or body_form"):
        load_providers([tmp_path])


async def test_query_post_form_body(prov_services: Services) -> None:
    definition = prov_services.providers.get("testprov")
    assert definition is not None
    definition.method = "POST"
    definition.body_form = {"query": "getfile", "{ioc_type}_hash": "{value}"}
    definition.body_json = None
    definition.verdict_path = "query_status"
    definition.verdict_map = {"file_found": Verdict.MALICIOUS}
    client = prov_services.provider_client
    key = client.key_for(definition)
    ioc = IoC(type=IoCType.SHA256, value="abc123", original="abc123")
    with respx.mock:
        route = respx.post("https://prov.example.com/check/abc123").mock(
            return_value=httpx.Response(200, json={"query_status": "file_found"})
        )
        entry = await client.query(definition, key, ioc)
        assert route.called
        request = route.calls[0].request
        assert request.headers["Content-Type"] == "application/x-www-form-urlencoded"
        assert request.content == b"query=getfile&sha256_hash=abc123"
        assert request.headers["X-API-Key"] == "secret-provider-key-123"
        assert b"secret-provider-key-123" not in request.content
    assert entry.status == "ok"
    assert entry.verdict == Verdict.MALICIOUS


async def test_query_base_url_env_not_set(prov_services: Services) -> None:
    import os

    os.environ.pop("RAVN_PROVIDER_TESTPROV_URL", None)
    definition = prov_services.providers.get("testprov")
    assert definition is not None
    object.__setattr__(definition, "base_url", "")
    object.__setattr__(definition, "base_url_env", "RAVN_PROVIDER_TESTPROV_URL")
    client = prov_services.provider_client
    ioc = IoC(type=IoCType.IPV4, value="8.8.8.8", original="8.8.8.8")
    entry = await client.query(definition, "some-key", ioc)
    assert entry.status == "not_configured"
    assert "RAVN_PROVIDER_TESTPROV_URL" in (entry.error or "")


def test_provider_without_auth_is_public(tmp_path: Path) -> None:
    """No auth_header/key_env = keyless public provider (crt.sh, CAA, CT logs): allowed."""
    public = PROVIDER_YAML.replace('auth_header: "X-API-Key"\n', "").replace(
        'key_env: "RAVN_PROVIDER_TESTPROV_API_KEY"\n', ""
    )
    (tmp_path / "public.yaml").write_text(public, encoding="utf-8")
    providers = load_providers([tmp_path])
    assert providers.get("testprov").key_env is None


def test_provider_auth_without_key_env_rejected(tmp_path: Path) -> None:
    (tmp_path / "bad.yaml").write_text(
        PROVIDER_YAML.replace('key_env: "RAVN_PROVIDER_TESTPROV_API_KEY"\n', ""),
        encoding="utf-8",
    )
    with pytest.raises(ProviderError, match="key_env"):
        load_providers([tmp_path])


async def test_query_public_provider_sends_no_auth(prov_services: Services) -> None:
    definition = prov_services.providers.get("testprov")
    assert definition is not None
    object.__setattr__(definition, "key_env", None)
    object.__setattr__(definition, "auth_header", None)
    client = prov_services.provider_client
    ioc = IoC(type=IoCType.IPV4, value="8.8.8.8", original="8.8.8.8")
    with respx.mock:
        route = respx.get("https://prov.example.com/check/8.8.8.8").mock(
            return_value=httpx.Response(200, json={"verdict": "clean"})
        )
        entry = await client.query(definition, None, ioc)
        assert route.called
        assert "x-api-key" not in route.calls[0].request.headers
    assert entry.status == "ok" and entry.verdict == Verdict.HARMLESS


def test_provider_path_map_key_must_be_an_ioc_type(tmp_path: Path) -> None:
    (tmp_path / "bad.yaml").write_text(
        PROVIDER_YAML + 'path_map:\n  notatype: "/x/{value}"\n', encoding="utf-8"
    )
    with pytest.raises(ProviderError, match="not an IoC type"):
        load_providers([tmp_path])


def test_url_for_uses_path_map_and_query_param_key() -> None:
    providers = load_providers([REPO / "providers"])
    vt = providers.get("virustotal")
    assert vt is not None
    ioc = IoC(type=IoCType.DOMAIN, value="example.com", original="example.com")
    assert vt.url_for(ioc) == "https://www.virustotal.com/api/v3/domains/example.com"
    shodan = providers.get("shodan")
    assert shodan is not None
    ip = IoC(type=IoCType.IPV4, value="8.8.8.8", original="8.8.8.8")
    url = shodan.url_for(ip, key="shodan-key-123")
    assert url == "https://api.shodan.io/shodan/host/8.8.8.8?key=shodan-key-123"
    # without the key, no query param is appended
    assert shodan.url_for(ip) == "https://api.shodan.io/shodan/host/8.8.8.8"


async def test_numeric_verdict_thresholds(prov_services: Services) -> None:
    definition = prov_services.providers.get("testprov")
    assert definition is not None
    definition.verdict_path = "score"
    definition.verdict_map = {}
    definition.verdict_thresholds = {Verdict.MALICIOUS: 75, Verdict.SUSPICIOUS: 1}
    client = prov_services.provider_client
    key = client.key_for(definition)
    ioc = IoC(type=IoCType.IPV4, value="8.8.8.8", original="8.8.8.8")
    with respx.mock:
        respx.get("https://prov.example.com/check/8.8.8.8").mock(
            return_value=httpx.Response(200, json={"score": 90})
        )
        entry = await client.query(definition, key, ioc)
        assert entry.verdict == Verdict.MALICIOUS
    with respx.mock:
        respx.get("https://prov.example.com/check/8.8.8.8").mock(
            return_value=httpx.Response(200, json={"score": 10})
        )
        entry = await client.query(definition, key, ioc)
        assert entry.verdict == Verdict.SUSPICIOUS
    with respx.mock:
        respx.get("https://prov.example.com/check/8.8.8.8").mock(
            return_value=httpx.Response(200, json={"score": 0})
        )
        entry = await client.query(definition, key, ioc)
        assert entry.verdict == Verdict.UNKNOWN


def test_provider_file_must_be_https(tmp_path: Path) -> None:
    (tmp_path / "bad.yaml").write_text(
        PROVIDER_YAML.replace("https://prov.example.com", "http://prov.example.com"),
        encoding="utf-8",
    )
    with pytest.raises(ProviderError, match="https"):
        load_providers([tmp_path])


def test_provider_path_template_needs_value(tmp_path: Path) -> None:
    (tmp_path / "bad.yaml").write_text(
        PROVIDER_YAML.replace('path_template: "/check/{value}"', 'path_template: "/check"'),
        encoding="utf-8",
    )
    providers = load_providers([tmp_path])
    assert validate_providers(providers) != []


async def test_query_sends_key_only_in_auth_header(prov_services: Services) -> None:
    with respx.mock:
        route = respx.get("https://prov.example.com/check/8.8.8.8").mock(
            return_value=httpx.Response(200, json={"verdict": "malicious", "score": 99})
        )
        client = prov_services.provider_client
        definition = prov_services.providers.get("testprov")
        assert definition is not None
        ioc = IoC(type=IoCType.IPV4, value="8.8.8.8", original="8.8.8.8")
        entry = await client.query(definition, client.key_for(definition), ioc)
        assert route.called
        request = route.calls[0].request
        assert request.headers["X-API-Key"] == "secret-provider-key-123"
        assert "secret-provider-key-123" not in request.url.path
    assert entry.status == "ok"
    assert entry.verdict == Verdict.MALICIOUS
    assert entry.data == {"verdict": "malicious", "score": 99}


async def test_query_maps_verdict_and_handles_failures(prov_services: Services) -> None:
    with respx.mock:
        respx.get("https://prov.example.com/check/8.8.8.8").mock(
            return_value=httpx.Response(200, json={"verdict": "clean"})
        )
        respx.get("https://prov.example.com/check/9.9.9.9").mock(
            return_value=httpx.Response(500, json={"error": "boom"})
        )
        respx.get("https://prov.example.com/check/1.1.1.1").mock(
            side_effect=httpx.ConnectTimeout("nope")
        )
        client = prov_services.provider_client
        definition = prov_services.providers.get("testprov")
        assert definition is not None
        key = client.key_for(definition)

        def ioc(v: str) -> IoC:
            return IoC(type=IoCType.IPV4, value=v, original=v)

        clean = await client.query(definition, key, ioc("8.8.8.8"))
        assert clean.status == "ok" and clean.verdict == Verdict.HARMLESS
        http_err = await client.query(definition, key, ioc("9.9.9.9"))
        assert http_err.status == "http" and "500" in (http_err.error or "")
        assert "secret-provider-key-123" not in (http_err.error or "")
        timeout = await client.query(definition, key, ioc("1.1.1.1"))
        assert timeout.status == "timeout"


async def test_missing_key_is_not_configured(prov_services: Services) -> None:
    import os

    os.environ.pop("RAVN_PROVIDER_TESTPROV_API_KEY", None)
    client = prov_services.provider_client
    definition = prov_services.providers.get("testprov")
    assert definition is not None
    ioc = IoC(type=IoCType.IPV4, value="8.8.8.8", original="8.8.8.8")
    entry = await client.query(definition, client.key_for(definition), ioc)
    assert entry.status == "not_configured"
    assert entry.verdict == Verdict.UNKNOWN


async def test_engine_fans_out_aggregates_and_caches(
    prov_services: Services, monkeypatch: pytest.MonkeyPatch
) -> None:
    with respx.mock:
        route = respx.get("https://prov.example.com/check/8.8.8.8").mock(
            return_value=httpx.Response(200, json={"verdict": "suspicious"})
        )
        engine: Engine = prov_services.engine
        first = await engine.run(Request(lookup="ip"), "8.8.8.8")
        assert first.verdict == Verdict.SUSPICIOUS  # aggregated from the provider entry
        by_provider = {e.provider: e for e in first.entries}
        assert by_provider["testprov"].status == "ok"
        assert by_provider["example"].status == "not_configured"  # built-in, no key set
        # repeat question: served from the lookup cache, no second provider call
        second = await engine.run(Request(lookup="ip"), "8.8.8.8")
        assert second.id == first.id
        assert route.call_count == 1


def test_provider_key_is_redacted_from_logs(prov_services: Services) -> None:
    REDACTOR.add("secret-provider-key-123")
    assert REDACTOR.redact("leaked secret-provider-key-123 here") == "leaked *** here"


async def test_query_merges_multiple_paths_into_one_entry(prov_services: Services) -> None:
    """A path_map list queries several endpoints; one entry carries data keyed by path."""
    definition = prov_services.providers.get("testprov")
    assert definition is not None
    definition.path_map = {"ipv4": ["/check/{value}", "/extra/{value}"]}
    definition.verdict_path = "verdict"
    definition.verdict_map = {"malicious": Verdict.MALICIOUS}
    client = prov_services.provider_client
    key = client.key_for(definition)
    ioc = IoC(type=IoCType.IPV4, value="8.8.8.8", original="8.8.8.8")
    with respx.mock:
        respx.get("https://prov.example.com/check/8.8.8.8").mock(
            return_value=httpx.Response(200, json={"verdict": "clean", "breaches": 3})
        )
        respx.get("https://prov.example.com/extra/8.8.8.8").mock(
            return_value=httpx.Response(200, json={"verdict": "malicious", "pastes": 1})
        )
        entry = await client.query(definition, key, ioc)
    assert entry.status == "ok"
    assert entry.verdict == Verdict.MALICIOUS  # worst of the per-endpoint verdicts
    assert entry.data == {
        "/check/{value}": {"verdict": "clean", "breaches": 3},
        "/extra/{value}": {"verdict": "malicious", "pastes": 1},
    }


async def test_query_multi_path_all_fail_reports_status(prov_services: Services) -> None:
    definition = prov_services.providers.get("testprov")
    assert definition is not None
    definition.path_map = {"ipv4": ["/check/{value}", "/extra/{value}"]}
    client = prov_services.provider_client
    key = client.key_for(definition)
    ioc = IoC(type=IoCType.IPV4, value="8.8.8.8", original="8.8.8.8")
    with respx.mock:
        respx.get("https://prov.example.com/check/8.8.8.8").mock(return_value=httpx.Response(404))
        respx.get("https://prov.example.com/extra/8.8.8.8").mock(
            side_effect=httpx.ConnectTimeout("nope")
        )
        entry = await client.query(definition, key, ioc)
    assert entry.status == "http"
    assert entry.verdict == Verdict.UNKNOWN


def test_hibp_answers_email_and_domain() -> None:
    """One provider, both lookups: email -> breaches + pastes, domain -> site breaches."""
    providers = load_providers([REPO / "providers"])
    hibp = providers.get("hibp")
    assert hibp is not None
    assert set(hibp.accepts) == {IoCType.EMAIL, IoCType.DOMAIN}
    email = IoC(type=IoCType.EMAIL, value="user@example.com", original="user@example.com")
    domain = IoC(type=IoCType.DOMAIN, value="example.com", original="example.com")
    assert hibp.paths_for(email) == ["/breachedaccount/{value}", "/pastedaccount/{value}"]
    assert hibp.paths_for(domain) == ["/breaches?domain={value}"]
    assert "hibp" in {p.name for p in providers.for_type(IoCType.EMAIL)}
    assert "hibp" in {p.name for p in providers.for_type(IoCType.DOMAIN)}
