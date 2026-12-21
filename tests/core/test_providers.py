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
    # ADR-0030: only the providers wired for whole-range queries answer `cidr`
    cidr_names = [p.name for p in providers.for_type(IoCType.CIDR)]
    assert cidr_names == ["criminalip", "ipinfo", "shodan"]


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
    from ravn.core.providers import ProviderDef

    # a path_map REST provider (the old VirusTotal shape) picks the per-type path
    vt = ProviderDef.model_validate(
        {
            "name": "vtmap",
            "description": "path_map provider",
            "base_url": "https://www.virustotal.com",
            "accepts": ["domain", "ipv4"],
            "key_env": "RAVN_VTMAP_KEY",
            "auth_header": "x-apikey",
            "path_template": "/api/v3/files/{value}",
            "path_map": {
                "ipv4": "/api/v3/ip_addresses/{value}",
                "domain": "/api/v3/domains/{value}",
            },
        }
    )
    ioc = IoC(type=IoCType.DOMAIN, value="example.com", original="example.com")
    assert vt.url_for(ioc) == "https://www.virustotal.com/api/v3/domains/example.com"
    # a query-param-key provider (the old Shodan shape) appends the key only when present
    from ravn.core.providers import ProviderDef

    qp = ProviderDef.model_validate(
        {
            "name": "qprov",
            "description": "query-param key provider",
            "base_url": "https://api.shodan.io",
            "accepts": ["ipv4"],
            "auth_query_param": "key",
            "key_env": "RAVN_QPROV_KEY",
            "path_template": "/shodan/host/{value}",
        }
    )
    ip = IoC(type=IoCType.IPV4, value="8.8.8.8", original="8.8.8.8")
    url = qp.url_for(ip, key="shodan-key-123")
    assert url == "https://api.shodan.io/shodan/host/8.8.8.8?key=shodan-key-123"
    # without the key, no query param is appended
    assert qp.url_for(ip) == "https://api.shodan.io/shodan/host/8.8.8.8"


def test_path_override_method_body_and_cidr_slash() -> None:
    """ADR-0030: a path_map mapping overrides path, method and body per IoC type; a CIDR
    value keeps its slash in the request path."""
    from ravn.core.providers import ProviderDef

    definition = ProviderDef.model_validate(
        {
            "name": "batchprov",
            "description": "per-type override provider",
            "base_url": "https://api.example.com",
            "accepts": ["ipv4", "cidr"],
            "auth_header": "Authorization",
            "auth_scheme": "Bearer",
            "key_env": "RAVN_BATCHPROV_TOKEN",
            "path_template": "/{value}/json",
            "path_map": {"cidr": {"path": "/batch", "method": "POST", "body_json": ["{value}"]}},
        }
    )
    ip = IoC(type=IoCType.IPV4, value="8.8.8.8", original="8.8.8.8")
    cidr = IoC(type=IoCType.CIDR, value="8.8.8.0/24", original="8.8.8.0/24")
    assert definition.method_for(ip) == "GET"
    assert definition.paths_for(ip) == ["/{value}/json"]
    assert definition.body_for(ip) is None
    assert definition.method_for(cidr) == "POST"
    assert definition.paths_for(cidr) == ["/batch"]
    assert definition.body_for(cidr) == (b'["8.8.8.0/24"]', "application/json")
    assert definition.url_for(ip, key="t") == "https://api.example.com/8.8.8.8/json"
    # the CIDR slash stays literal in the path (no %2F)...
    assert definition.url_for_path("/cidr/report/{value}", cidr, key="t") == (
        "https://api.example.com/cidr/report/8.8.8.0/24"
    )
    # ...while other values are still fully quoted
    url = IoC(type=IoCType.URL, value="https://example.com/a/b", original="https://example.com/a/b")
    assert "%2F" in definition.url_for_path("/x/{value}", url)


def test_path_override_validation() -> None:
    from ravn.core.providers import ProviderDef

    base = {
        "description": "x",
        "base_url": "https://api.example.com",
        "accepts": ["cidr"],
        "path_template": "/{value}",
    }
    # a POST override needs exactly one body
    with pytest.raises(ValueError, match="exactly one of body_json or body_form"):
        ProviderDef.model_validate(
            {**base, "name": "bad1", "path_map": {"cidr": {"path": "/batch", "method": "POST"}}}
        )
    # a GET override must not carry a body
    with pytest.raises(ValueError, match="require method POST"):
        ProviderDef.model_validate(
            {
                **base,
                "name": "bad2",
                "path_map": {"cidr": {"path": "/batch", "method": "GET", "body_json": ["{value}"]}},
            }
        )


async def test_query_uses_the_per_type_override(prov_services: Services) -> None:
    """The client sends the override's method and JSON-array body for a CIDR target."""
    from ravn.core.providers import PathOverride

    definition = prov_services.providers.get("testprov")
    assert definition is not None
    definition.accepts.append(IoCType.CIDR)
    definition.path_map["cidr"] = PathOverride(path="/batch", method="POST", body_json=["{value}"])
    client = prov_services.provider_client
    cidr = IoC(type=IoCType.CIDR, value="8.8.8.0/24", original="8.8.8.0/24")
    with respx.mock:
        route = respx.post("https://prov.example.com/batch").mock(
            return_value=httpx.Response(200, json={"verdict": "clean"})
        )
        entry = await client.query(definition, "secret-provider-key-123", cidr)
    assert route.called
    assert route.calls[0].request.content == b'["8.8.8.0/24"]'
    assert route.calls[0].request.headers["Content-Type"] == "application/json"
    assert route.calls[0].request.headers["X-API-Key"] == "secret-provider-key-123"
    assert entry.status == "ok" and entry.verdict == Verdict.HARMLESS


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


LIBRARY_YAML = """
name: testlib
description: "library-backed test provider"
library: shodan
accepts: [ipv4, domain]
key_env: "RAVN_PROVIDER_TESTLIB_API_KEY"
timeout_seconds: 5
"""


def test_library_provider_loads_without_path_or_base(tmp_path: Path) -> None:
    (tmp_path / "testlib.yaml").write_text(LIBRARY_YAML, encoding="utf-8")
    providers = load_providers([tmp_path])
    definition = providers.get("testlib")
    assert definition is not None and definition.library == "shodan"
    assert validate_providers(providers) == []


def test_rest_provider_still_needs_path_template(tmp_path: Path) -> None:
    (tmp_path / "rest.yaml").write_text(
        PROVIDER_YAML.replace('path_template: "/check/{value}"\n', ""), encoding="utf-8"
    )
    with pytest.raises(ProviderError, match="path_template is required"):
        load_providers([tmp_path])


async def test_library_dispatch_uses_registered_adapter(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import ravn.core.providers as providers_mod
    from ravn.core.providers import ProviderClient

    (tmp_path / "testlib.yaml").write_text(LIBRARY_YAML, encoding="utf-8")
    definition = load_providers([tmp_path]).get("testlib")
    assert definition is not None

    seen: dict[str, object] = {}

    async def fake_adapter(defn, key, ioc):
        seen["key"] = key
        return providers_mod.ProviderEntry(
            provider=defn.name,
            ioc=ioc,
            status="ok",
            verdict=Verdict.UNKNOWN,
            data={"via": "library"},
            fetched_at=__import__("ravn.util", fromlist=["utcnow"]).utcnow(),
        )

    monkeypatch.setitem(providers_mod.LIBRARIES, "shodan", fake_adapter)
    client = ProviderClient(httpx.AsyncClient())
    ioc = IoC(type=IoCType.IPV4, value="8.8.8.8", original="8.8.8.8")
    entry = await client.query(definition, "the-key", ioc)
    assert entry.status == "ok" and entry.data == {"via": "library"}
    assert seen["key"] == "the-key"

    monkeypatch.setitem(providers_mod.LIBRARIES, "shodan", fake_adapter)
    entry = await client.query(definition, None, ioc)
    assert entry.status == "not_configured"


async def test_shodan_library_adapter_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    import shodan

    from ravn.core.provider_libraries import _shodan_query
    from ravn.core.providers import load_providers

    providers = load_providers([REPO / "providers"])
    definition = providers.get("shodan")
    assert definition is not None and definition.library == "shodan"
    assert set(definition.accepts) == {IoCType.IPV4, IoCType.IPV6, IoCType.DOMAIN, IoCType.CIDR}

    calls: list[tuple[str, object]] = []

    class FakeDNS:
        # the real shodan 1.31.0 Dns class only has domain_info (no domain/reverse/resolve)
        def domain_info(self, domain):
            calls.append(("dns.domain_info", domain))
            return {"subdomains": ["www"], "domain": domain}

    class FakeShodan:
        def __init__(self, key):
            calls.append(("init", key))
            self.dns = FakeDNS()

        def host(self, ip):
            calls.append(("host", ip))
            return {"ip_str": ip, "ports": [80]}

    monkeypatch.setattr(shodan, "Shodan", FakeShodan)

    ip = IoC(type=IoCType.IPV4, value="8.8.8.8", original="8.8.8.8")
    with respx.mock:
        reverse_route = respx.get("https://api.shodan.io/dns/reverse").mock(
            return_value=httpx.Response(200, json={"8.8.8.8": ["ptr.example.com"]})
        )
        entry = await _shodan_query(definition, "k", ip)
        assert reverse_route.called
        params = reverse_route.calls[0].request.url.params
        assert params["ips"] == "8.8.8.8" and params["key"] == "k"
    assert entry.status == "ok"
    assert entry.data == {
        "host": {"ip_str": "8.8.8.8", "ports": [80]},
        "reverse_dns": ["ptr.example.com"],
    }

    domain = IoC(type=IoCType.DOMAIN, value="example.com", original="example.com")
    with respx.mock:
        resolve_route = respx.get("https://api.shodan.io/dns/resolve").mock(
            return_value=httpx.Response(200, json={"example.com": "93.184.216.34"})
        )
        entry = await _shodan_query(definition, "k", domain)
        assert resolve_route.called
        params = resolve_route.calls[0].request.url.params
        assert params["hostnames"] == "example.com" and params["key"] == "k"
    assert entry.status == "ok"
    assert entry.data == {
        "dns": {"subdomains": ["www"], "domain": "example.com"},
        "resolved": "93.184.216.34",
    }
    assert ("dns.domain_info", "example.com") in calls

    entry = await _shodan_query(definition, None, ip)
    assert entry.status == "not_configured"

    class FailingShodan(FakeShodan):
        def host(self, ip):
            raise shodan.APIError("404 No information available")

    monkeypatch.setattr(shodan, "Shodan", FailingShodan)
    entry = await _shodan_query(definition, "k", ip)
    assert entry.status == "http"


async def test_shodan_library_whole_cidr_search(monkeypatch: pytest.MonkeyPatch) -> None:
    """ADR-0030: a CIDR block is one whole-range `net:` search through the shodan library."""
    import shodan

    from ravn.core.provider_libraries import _shodan_query
    from ravn.core.providers import load_providers

    definition = load_providers([REPO / "providers"]).get("shodan")
    assert definition is not None

    calls: list[tuple[str, object]] = []

    class FakeShodan:
        def __init__(self, key):
            calls.append(("init", key))

        def search(self, query, **kwargs):
            calls.append(("search", query))
            return {"total": 2, "matches": [{"ip_str": "8.8.8.1"}, {"ip_str": "8.8.8.2"}]}

    monkeypatch.setattr(shodan, "Shodan", FakeShodan)
    cidr = IoC(type=IoCType.CIDR, value="8.8.8.0/30", original="8.8.8.0/30")
    entry = await _shodan_query(definition, "k", cidr)
    assert entry.status == "ok"
    assert ("search", "net:8.8.8.0/30") in calls
    assert entry.data == {"total": 2, "matches": [{"ip_str": "8.8.8.1"}, {"ip_str": "8.8.8.2"}]}


async def test_virustotal_library_adapter_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    import vt

    from ravn.core.provider_libraries import _virustotal_query
    from ravn.core.providers import load_providers

    providers = load_providers([REPO / "providers"])
    definition = providers.get("virustotal")
    assert definition is not None and definition.library == "virustotal"
    assert IoCType.URL in definition.accepts  # the library adds URL lookups via vt.url_id()

    calls: list[tuple[str, str]] = []

    class FakeObject:
        def __init__(self, payload):
            self._payload = payload

        def to_dict(self):
            return self._payload

    class FakeClient:
        # vt-py is aiohttp-based: ravn must use the async API on the running loop, never
        # the sync make_sync() wrappers via asyncio.to_thread (cross-loop connector bug)
        def __init__(self, key, timeout=300):
            calls.append(("init", key))

        async def get_object_async(self, path, value):
            calls.append((path, value))
            return FakeObject({"data": {"attributes": {"last_analysis_stats": {"malicious": 7}}}})

        async def close_async(self):
            calls.append(("close", ""))

    monkeypatch.setattr(vt, "Client", FakeClient)

    sha_value = "d507eb2e9eae40720d898a68cde4b5d0a631536bcbb9533aca3acd0874a9c082"
    sha = IoC(type=IoCType.SHA256, value=sha_value, original=sha_value)
    entry = await _virustotal_query(definition, "k", sha)
    assert entry.status == "ok"
    assert ("/files/{}", sha.value) in calls
    assert entry.verdict == Verdict.MALICIOUS  # 7 malicious engines >= threshold 5

    url = IoC(type=IoCType.URL, value="http://example.com/x", original="http://example.com/x")
    entry = await _virustotal_query(definition, "k", url)
    assert entry.status == "ok"
    # URLs go through vt.url_id() (base64url), not the raw value
    url_calls = [c for c in calls if c[0] == "/urls/{}"]
    assert url_calls and url_calls[0][1] == vt.url_id("http://example.com/x") != url.value

    entry = await _virustotal_query(definition, None, sha)
    assert entry.status == "not_configured"

    class FailingClient(FakeClient):
        async def get_object_async(self, path, value):
            raise vt.APIError("NotFoundError: object not found", 404)

    monkeypatch.setattr(vt, "Client", FailingClient)
    entry = await _virustotal_query(definition, "k", sha)
    assert entry.status == "http"
