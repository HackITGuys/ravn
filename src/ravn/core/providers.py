"""Centralised intelligence providers (ADR-0028): Ravn holds the service keys and performs
the queries; bots and MCP clients only authenticate to Ravn.

A provider is one YAML file in `providers/` (plus any `RAVN_PROVIDERS_DIR` override). It
declares its own `base_url` (https only — Ravn never sends a key anywhere else), the auth
header the key goes in (`key_env` names the env variable / Docker secret holding the key), the
IoC types it answers, a `path_template` for the GET request (or `method: POST` with a
`body_json`/`body_form` template), and how to read a verdict out of the JSON response
(`verdict_path` + `verdict_map`/`verdict_thresholds`). A provider whose key or base URL is not
set answers `status: "not_configured"` and is skipped, never an error.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote, urlencode, urlsplit

import httpx
import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

from ravn.core.models import IoC, IoCType, ProviderEntry, Verdict
from ravn.core.provider_libraries import LIBRARIES
from ravn.logging import get_logger
from ravn.util import load_json_limited, read_secret, utcnow

log = get_logger(__name__)

PROVIDER_NAME_PATTERN = r"^[a-z0-9_-]{1,32}$"
DEFAULT_TIMEOUT_SECONDS = 10.0
MAX_RESPONSE_BYTES = 5 * 1024 * 1024


class ProviderError(ValueError):
    """The provider file is not acceptable (bad name, non-https base_url, …)."""


class PathOverride(BaseModel):
    """A per-IoC-type request override inside `path_map` (ADR-0030).

    Lets one provider answer one type differently from the rest — e.g. ipinfo answers single
    addresses with `GET /{value}/json` but a whole CIDR block with `POST /batch` and the block
    in a JSON array body.
    """

    model_config = ConfigDict(extra="forbid")

    path: str | list[str] = Field(min_length=1)
    """The request path(s) for this IoC type; a list queries each and merges the answers."""

    method: Literal["GET", "POST"] | None = None
    """Null: inherit the provider's top-level `method`."""

    body_json: dict[str, str] | list[str] | None = None
    """POST body for this type: a JSON object, or a JSON array when it is a list."""

    body_form: dict[str, str] | None = None


class ProviderDef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=PROVIDER_NAME_PATTERN)
    description: str = Field(min_length=1, max_length=200)
    base_url: str = Field(default="", max_length=500)
    """Literal https base. One of base_url / base_url_env."""

    base_url_env: str | None = Field(default=None, pattern=r"^[A-Z0-9_]{1,100}$")
    """Env var / Docker secret holding the base URL (self-hosted services, e.g. DependencyTrack).
    Unset: the provider answers `status: "not_configured"`. Still https-only."""

    method: Literal["GET", "POST"] = "GET"
    accepts: list[IoCType] = Field(min_length=1)
    auth_header: str | None = Field(default=None, min_length=1, max_length=100)
    """The header the API key is sent in, e.g. `X-API-Key`. One of the two auth fields."""

    auth_scheme: str | None = Field(default=None, max_length=20)
    """Optional scheme prefix for the key, e.g. `Bearer`."""

    auth_query_param: str | None = Field(default=None, pattern=r"^[A-Za-z0-9_-]{1,50}$")
    """Query parameter the key is sent as instead of a header (e.g. Shodan's `key`)."""

    key_env: str | None = Field(default=None, pattern=r"^[A-Z0-9_]{1,100}$")
    """Env variable / Docker secret holding the key, e.g. `RAVN_PROVIDER_VIRUSTOTAL_API_KEY`.
    Unset: a public provider that needs no key (crt.sh, CAA via DoH, Cert Spotter) — it runs
    unauthenticated. Set but empty: the provider answers `status: "not_configured"`."""

    library: str | None = Field(default=None, pattern=r"^[a-z0-9_-]{1,32}$")
    """Official client library backing this provider (ADR-0029), e.g. `shodan`. The library
    adapter implements the same query contract as the REST path; path/body fields and base_url
    are then optional (the library knows its own endpoint)."""

    path_template: str = Field(default="", max_length=500)
    """GET path appended to base_url; `{ioc_type}` and `{value}` are substituted (quoted).
    Required unless `library` is set."""

    path_map: dict[str, str | list[str] | PathOverride] = Field(default_factory=dict)
    """Per-IoC-type overrides (key = IoC type, e.g. `ipv4`). A string value is a path template
    overriding path_template; a list queries each path and merges the answers into one entry
    (e.g. HIBP breachedaccount + pastedaccount for one email); a mapping is a full per-type
    request override (path, method, body) — e.g. a whole-CIDR endpoint next to per-IP paths
    (ADR-0030)."""

    body_json: dict[str, str] | list[str] | None = Field(default=None)
    """POST body as a JSON object — or a JSON array when the value is a list (e.g. ipinfo's
    `/batch` takes `["203.0.113.0/24"]`); entries are templates ({ioc_type}, {value})."""

    body_form: dict[str, str] | None = Field(default=None)
    """POST body as urlencoded form fields; keys and values are templates. Exactly one of
    body_json / body_form is required when method is POST."""

    verdict_path: str = Field(default="", max_length=200)
    """Dot path into the JSON response whose value maps to a verdict, e.g. `data.verdict`."""

    verdict_map: dict[str, Verdict] = Field(default_factory=dict)
    """String response value → verdict. Anything unmapped (or a missing path) is `unknown`."""

    verdict_thresholds: dict[Verdict, float] = Field(default_factory=dict)
    """Numeric thresholds: when the verdict_path value is a number, the most severe verdict whose
    threshold it reaches applies (e.g. VirusTotal's malicious-engine count)."""

    timeout_seconds: float = Field(default=DEFAULT_TIMEOUT_SECONDS, gt=0, le=60)
    source: str = Field(default="", exclude=True)

    @model_validator(mode="after")
    def _auth_and_path_map(self) -> ProviderDef:
        if self.auth_header and self.auth_query_param:
            raise ValueError("auth_header and auth_query_param are mutually exclusive")
        if (self.auth_header or self.auth_query_param) and not self.key_env:
            raise ValueError("auth_header/auth_query_param need a key_env to carry")
        if not self.library:
            if bool(self.base_url) == bool(self.base_url_env):
                raise ValueError("exactly one of base_url or base_url_env is required")
            if not self.path_template:
                raise ValueError("path_template is required for REST providers")
        if self.method == "POST" and bool(self.body_json) == bool(self.body_form):
            raise ValueError("POST needs exactly one of body_json or body_form")
        if self.method == "GET" and (self.body_json or self.body_form):
            raise ValueError("body_json/body_form require method POST")
        valid_types = {t.value for t in IoCType}
        for ioc_type, value in self.path_map.items():
            if ioc_type not in valid_types:
                raise ValueError(f"path_map key {ioc_type!r} is not an IoC type")
            if isinstance(value, PathOverride):
                method = value.method or self.method
                if method == "POST" and bool(value.body_json) == bool(value.body_form):
                    raise ValueError(
                        "a POST path override needs exactly one of body_json or body_form"
                    )
                if method == "GET" and (value.body_json or value.body_form):
                    raise ValueError("body_json/body_form require method POST")
        return self

    def base(self) -> str:
        """The effective base URL; empty when base_url_env is set but the env var is missing."""
        if self.base_url:
            return self.base_url
        return read_secret(self.base_url_env or "") or ""

    def _override_for(self, ioc: IoC) -> PathOverride | None:
        raw = self.path_map.get(ioc.type.value)
        return raw if isinstance(raw, PathOverride) else None

    def paths_for(self, ioc: IoC) -> list[str]:
        """The request paths for this indicator: path_map wins over path_template; a list value
        means several endpoints are queried and merged into one entry."""
        raw = self.path_map.get(ioc.type.value, self.path_template)
        if isinstance(raw, PathOverride):
            raw = raw.path
        return [raw] if isinstance(raw, str) else list(raw)

    def method_for(self, ioc: IoC) -> Literal["GET", "POST"]:
        """The HTTP method for this indicator: a path override may set its own."""
        override = self._override_for(ioc)
        return (override.method if override is not None else None) or self.method

    def _bodies_for(
        self, ioc: IoC
    ) -> tuple[dict[str, str] | list[str] | None, dict[str, str] | None]:
        override = self._override_for(ioc)
        if override is not None and (override.body_json or override.body_form):
            return override.body_json, override.body_form
        return self.body_json, self.body_form

    def path_for(self, ioc: IoC) -> str:
        """The first request path for this indicator."""
        return self.paths_for(ioc)[0]

    def url_for_path(
        self, path: str, ioc: IoC, key: str | None = None, base: str | None = None
    ) -> str:
        # a CIDR keeps its slash: /v1/cidr/report/203.0.113.0/24, not %2F
        safe = "/" if ioc.type is IoCType.CIDR else ""
        rendered = path.format(ioc_type=ioc.type.value, value=quote(ioc.value, safe=safe))
        if not rendered.startswith("/"):
            rendered = "/" + rendered
        url = (base if base is not None else self.base()).rstrip("/") + rendered
        if self.auth_query_param and key is not None:
            separator = "&" if "?" in url else "?"
            url = f"{url}{separator}{self.auth_query_param}={quote(key, safe='')}"
        return url

    def url_for(self, ioc: IoC, key: str | None = None, base: str | None = None) -> str:
        return self.url_for_path(self.path_for(ioc), ioc, key, base)

    def body_for(self, ioc: IoC) -> tuple[bytes, str] | None:
        """The POST body and its content type, templated with {ioc_type}/{value}."""
        body_json, body_form = self._bodies_for(ioc)
        if body_json is not None:
            if isinstance(body_json, list):  # a JSON array body, e.g. ipinfo /batch
                rendered_list = [
                    item.format(ioc_type=ioc.type.value, value=ioc.value) for item in body_json
                ]
                return json.dumps(rendered_list).encode(), "application/json"
            rendered = {
                key.format(ioc_type=ioc.type.value, value=ioc.value): value.format(
                    ioc_type=ioc.type.value, value=ioc.value
                )
                for key, value in body_json.items()
            }
            return json.dumps(rendered).encode(), "application/json"
        if body_form is not None:
            rendered = {
                key.format(ioc_type=ioc.type.value, value=ioc.value): value.format(
                    ioc_type=ioc.type.value, value=ioc.value
                )
                for key, value in body_form.items()
            }
            return urlencode(rendered).encode(), "application/x-www-form-urlencoded"
        return None


class ProviderSet:
    """The loaded providers by name; a later directory overrides one of the same name."""

    def __init__(self, providers: dict[str, ProviderDef]) -> None:
        self.providers = providers

    def get(self, name: str) -> ProviderDef | None:
        return self.providers.get(name)

    def for_type(self, ioc_type: IoCType) -> list[ProviderDef]:
        """Every provider that answers this indicator type, in a stable (name) order."""
        return sorted(
            (p for p in self.providers.values() if ioc_type in p.accepts),
            key=lambda p: p.name,
        )

    def __iter__(self) -> Iterator[ProviderDef]:
        return iter(self.providers.values())

    def __len__(self) -> int:
        return len(self.providers)


def load_providers(directories: Iterable[Path]) -> ProviderSet:
    """Load provider files; a later directory overrides providers of the same name."""
    loaded: dict[str, ProviderDef] = {}
    for directory in directories:
        if not directory.is_dir():
            continue
        for path in sorted(directory.glob("*.yaml")):
            try:
                data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
                if not isinstance(data, dict):
                    raise ValueError("the file must be a mapping")
                definition = ProviderDef.model_validate({**data, "source": path.name})
            except (yaml.YAMLError, ValueError) as exc:
                raise ProviderError(f"{path}: {exc}") from exc
            if definition.base_url and urlsplit(definition.base_url).scheme != "https":
                raise ProviderError(f"{path}: base_url must be https:// (keys must never leave it)")
            loaded[definition.name] = definition
    return ProviderSet(loaded)


def validate_providers(providers: ProviderSet) -> list[str]:
    """Problems with the loaded providers, as readable messages (empty list = all good)."""
    problems: list[str] = []
    for definition in providers:
        if definition.library:
            continue  # library-backed providers (ADR-0029) need no path template
        # (method, path, body) per request shape: the top-level one plus one per path_map entry
        shapes: list[tuple[str, str, dict[str, str] | list[str]]] = [
            (
                definition.method,
                definition.path_template,
                definition.body_json or definition.body_form or {},
            )
        ]
        for value in definition.path_map.values():
            if isinstance(value, PathOverride):
                paths = value.path if isinstance(value.path, list) else [value.path]
                method = value.method or definition.method
                body = value.body_json or value.body_form or {}
            else:
                paths = value if isinstance(value, list) else [value]
                method = definition.method
                body = definition.body_json or definition.body_form or {}
            shapes.extend((method, path, body) for path in paths)
        for verb, path, body in shapes:
            if verb == "GET":
                if "{value}" not in path:
                    problems.append(f"{definition.name}: every path must contain {{value}}")
            else:
                items = body if isinstance(body, list) else list(body.values())
                if not any("{value}" in str(item) for item in items):
                    problems.append(f"{definition.name}: a POST body field must contain {{value}}")
    return problems


def _verdict_at(data: Any, dot_path: str) -> tuple[bool, Any]:
    """Follow a dot path into parsed JSON. Returns (found, value)."""
    current = data
    for part in dot_path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return False, None
    return True, current


class ProviderClient:
    """Runs one provider query over the shared httpx client. The key never leaves the auth
    header; errors carry status and a caller-readable message, never the key."""

    def __init__(
        self, http: httpx.AsyncClient, max_response_bytes: int = MAX_RESPONSE_BYTES
    ) -> None:
        self._http = http
        self._max_bytes = max_response_bytes

    def key_for(self, definition: ProviderDef) -> str | None:
        """The provider's API key from env or /run/secrets; None = not configured (or public)."""
        if not definition.key_env:
            return None
        return read_secret(definition.key_env)

    async def query(self, definition: ProviderDef, key: str | None, ioc: IoC) -> ProviderEntry:
        if definition.key_env and key is None:
            return ProviderEntry(
                provider=definition.name,
                ioc=ioc,
                status="not_configured",
                verdict=Verdict.UNKNOWN,
                error=f"{definition.key_env} is not set",
                fetched_at=utcnow(),
            )
        if definition.library:
            adapter = LIBRARIES.get(definition.library)
            if adapter is None:
                return self._entry(
                    definition, ioc, "error", f"unknown library {definition.library!r}"
                )
            return await adapter(definition, key, ioc)
        headers = {}
        if definition.auth_header and key is not None:
            auth_value = f"{definition.auth_scheme} {key}" if definition.auth_scheme else key
            headers[definition.auth_header] = auth_value
        base = definition.base()
        if not base:
            return ProviderEntry(
                provider=definition.name,
                ioc=ioc,
                status="not_configured",
                verdict=Verdict.UNKNOWN,
                error=f"{definition.base_url_env} is not set",
                fetched_at=utcnow(),
            )
        if urlsplit(base).scheme != "https":
            return self._entry(definition, ioc, "error", "base_url must be https://")
        method = definition.method_for(ioc)
        body = definition.body_for(ioc) if method == "POST" else None
        if body is not None:
            content, content_type = body
            headers["Content-Type"] = content_type
        # one provider may query several endpoints for the same indicator (path_map list);
        # the answers merge into a single entry keyed by path when there is more than one
        paths = definition.paths_for(ioc)
        results: list[tuple[str, str, Any, Verdict, str]] = []  # (path, status, data, verdict, msg)
        for path in paths:
            url = definition.url_for_path(path, ioc, key, base=base)
            try:
                if body is not None:
                    response = await self._http.post(
                        url, headers=headers, content=content, timeout=definition.timeout_seconds
                    )
                elif method == "POST":
                    response = await self._http.post(
                        url, headers=headers, timeout=definition.timeout_seconds
                    )
                else:
                    response = await self._http.get(
                        url, headers=headers, timeout=definition.timeout_seconds
                    )
            except httpx.TimeoutException:
                results.append((path, "timeout", None, Verdict.UNKNOWN, "timeout"))
                continue
            except httpx.HTTPError:
                results.append((path, "unreachable", None, Verdict.UNKNOWN, "unreachable"))
                continue
            if response.status_code >= 400:
                results.append(
                    (path, "http", None, Verdict.UNKNOWN, f"HTTP {response.status_code}")
                )
                continue
            try:
                payload = load_json_limited(response.content, max_bytes=self._max_bytes)
            except ValueError:
                results.append((path, "parse", None, Verdict.UNKNOWN, "unreadable response"))
                continue
            results.append((path, "ok", payload, self._verdict_of(definition, payload), ""))
        ok = [r for r in results if r[1] == "ok"]
        if not ok:
            _, status, _, _, _ = results[0]
            detail = "; ".join(f"{path}: {msg}" for path, _, _, _, msg in results)
            return self._entry(definition, ioc, status, detail)
        verdict = max((r[3] for r in ok), key=lambda v: v.severity)
        merged: Any = ok[0][2] if len(ok) == 1 else {path: payload for path, _, payload, _, _ in ok}
        return ProviderEntry(
            provider=definition.name,
            ioc=ioc,
            status="ok",
            verdict=verdict,
            data=merged,
            fetched_at=utcnow(),
        )

    @staticmethod
    def _verdict_of(definition: ProviderDef, data: Any) -> Verdict:
        """Map one response document to a verdict via verdict_path + map/thresholds."""
        if not definition.verdict_path:
            return Verdict.UNKNOWN
        found, value = _verdict_at(data, definition.verdict_path)
        if not found or isinstance(value, bool):
            return Verdict.UNKNOWN
        if isinstance(value, (int, float)) and definition.verdict_thresholds:
            reached = [v for v, t in definition.verdict_thresholds.items() if value >= t]
            if reached:
                return max(reached, key=lambda v: v.severity)
            return Verdict.UNKNOWN
        return definition.verdict_map.get(str(value).lower(), Verdict.UNKNOWN)

    @staticmethod
    def _entry(definition: ProviderDef, ioc: IoC, status: str, error: str) -> ProviderEntry:
        return ProviderEntry(
            provider=definition.name,
            ioc=ioc,
            status=status,
            verdict=Verdict.UNKNOWN,
            error=error,
            fetched_at=utcnow(),
        )


def aggregate_verdict(entries: list[ProviderEntry]) -> Verdict:
    """The worst verdict among the entries that returned data (ADR-0028 §3)."""
    verdicts = [e.verdict for e in entries if e.status == "ok" and e.data is not None]
    if not verdicts:
        return Verdict.UNKNOWN
    return max(verdicts, key=lambda v: v.severity)
