"""c99.nl: subdomains, WHOIS, WAF, reverse IP, Tor, reputation and phone lookups.

API docs: https://api.c99.nl/  (the per-API documentation is on the same host; the catalogue
          page links it). Endpoint names and query parameters verified against the live service.
Mode:     lookup
Client:   httpx
Auth:     one key, RAVN_C99_API_KEY, passed as the `key` query parameter. Every call spends a
          credit from the account, so these providers are deliberately not part of the default
          `ip`/`domain`/`url` tasks; run them through the `c99` task.

Errors:   c99 answers HTTP 200 for most failures, with either a plain-text sentence
          ("Make sure you fill in a domain.") or JSON ``{"success": false, "error": ...}``.
          `_read` turns those into error/not_found findings instead of facts.

TODO:     Response *shapes* (as opposed to endpoint names and parameters) have not been checked
          against a live key. The parsers below are defensive: JSON scalars and string lists
          become facts and tags, plain text becomes key/value facts or list entries, and an HTML
          body is treated as an error. Tighten them against a real key before relying on the
          exact fact labels.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, ClassVar

from ravn.core.models import Fact, Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, fact

C99_URL = "https://api.c99.nl/"

# Bodies that mean "no usable answer" rather than data. Matched case-insensitively.
_ERROR_BODIES: tuple[tuple[str, str], ...] = (
    ("api key does not exist", "error:api key"),
    ("api key is invalid", "error:api key"),
    ("no api key", "error:api key"),
    ("too many requests", "error:rate limited by the source"),
    ("no credits", "error:no c99 credits left on the account"),
    ("credit", "error:no c99 credits left on the account"),
    ("fill in", "error:the source rejected the input"),
    ("no ip given", "error:the source rejected the input"),
    ("no results", "not_found"),
    ("not found", "not_found"),
)


def _classify(text: str) -> str | None:
    """What a c99 body means: 'error:<message>', 'not_found', or None for data."""
    lowered = text.lower()
    if lowered.lstrip().startswith("<"):
        return "error:unexpected response from the source"
    for needle, meaning in _ERROR_BODIES:
        if needle in lowered:
            return meaning
    return None


def _strings(value: Any, depth: int = 0) -> list[str]:
    """Every non-empty scalar inside a JSON value, in order, de-duplicated."""
    if depth > 4:
        return []
    out: list[str] = []
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        out.append(str(value))
    elif isinstance(value, list):
        for item in value:
            out.extend(_strings(item, depth + 1))
    elif isinstance(value, dict):
        for item in value.values():
            out.extend(_strings(item, depth + 1))
    unique: list[str] = []
    seen: set[str] = set()
    for item in out:
        if item.strip() and item not in seen:
            seen.add(item)
            unique.append(item)
    return unique


def _list_from(data: Mapping[str, Any], keys: tuple[str, ...]) -> list[str]:
    """The first of `keys` that is present, flattened to strings."""
    for key in keys:
        if key in data:
            return _strings(data[key])[:100]
    return []


def _pairs(lines: list[str]) -> list[Fact]:
    """`Key: value` lines become facts; the key is used as the label."""
    facts: list[Fact] = []
    for line in lines:
        key, sep, value = line.partition(":")
        if sep and key.strip() and value.strip():
            facts.append(fact(key.strip()[:40].capitalize(), value.strip()[:200]))
    return facts


@dataclass
class _Payload:
    data: dict[str, Any]
    text: str
    body: str

    @property
    def raw(self) -> dict[str, Any]:
        """The entire original response: the parsed JSON, or the whole body text.

        Nothing is truncated here; the output trims the payload for callers (ADR-0017).
        """
        return self.data if self.data else {"body": self.body}


class _C99(BaseProvider):
    """Shared key handling, error mapping and response reading."""

    endpoint: ClassVar[str]
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    rate_limit: ClassVar[RateLimit] = RateLimit(per_second=1)
    base_urls: ClassVar[tuple[str, ...]] = (C99_URL,)

    credential_attr: ClassVar[str] = "c99_api_key"

    def query(self, ioc: IoC) -> dict[str, str]:
        """The endpoint parameters for this indicator (implemented per provider)."""
        raise NotImplementedError

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        query = {"key": self.secret(self.settings.c99_api_key), **self.query(ioc)}
        response = await self.http.get(f"{C99_URL}{self.endpoint}", params=query)
        response.raise_for_status()
        payload = self._read(ioc, response.text)
        return payload if isinstance(payload, Finding) else self.build(ioc, payload)

    def _read(self, ioc: IoC, body: str) -> Finding | _Payload:
        """A finding when the body is an error or empty, else the parsed payload."""
        text = body.strip()
        if not text:
            return self.not_found(ioc)
        if text.startswith("{"):
            try:
                data = json.loads(text)
            except ValueError:
                return self.error(ioc, "unexpected response from the source")
            if not isinstance(data, dict):
                return self.error(ioc, "unexpected response from the source")
            if data.get("success") is False:
                return self._problem(ioc, str(data.get("error") or ""), data)
            return _Payload(data=data, text="", body=text)
        meaning = _classify(text)
        if meaning is not None:
            return self._problem(ioc, text, {"body": text})
        return _Payload(data={}, text=text, body=text)

    def _problem(self, ioc: IoC, message: str, raw: dict[str, Any]) -> Finding:
        meaning = _classify(message) or f"error:{message}"
        if meaning == "not_found":
            return self.not_found(ioc, raw=raw)
        return self.error(ioc, meaning.removeprefix("error:")[:200])

    # --- turning a payload into a finding

    def build(self, ioc: IoC, payload: _Payload) -> Finding:
        raise NotImplementedError

    def entries(self, payload: _Payload) -> list[str]:
        """The answer as a list: JSON string lists first, else the text's lines."""
        if payload.data:
            for key in ("subdomains", "domains", "results", "records", "data", "hosts", "ips"):
                if key in payload.data:
                    return _strings(payload.data[key])[:100]
            return [s for s in _strings(payload.data) if s.lower() not in {"true", "false"}][:100]
        return [line.strip() for line in payload.text.splitlines() if line.strip()][:100]


class SubdomainProvider(_C99):
    """Subdomain Finder and CloudFlare Resolver: subdomains of a domain."""

    name: ClassVar[str] = "c99_subdomains"
    display_name: ClassVar[str] = "c99 Subdomain Finder"
    about: ClassVar[str] = (
        "lists subdomains of the domain via the c99.nl Subdomain Finder (credit-metered)"
    )
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.DOMAIN})
    cache_ttl: ClassVar[timedelta] = timedelta(hours=24)
    timeout_seconds: ClassVar[float] = 45.0
    endpoint: ClassVar[str] = "subdomainfinder"

    def query(self, ioc: IoC) -> dict[str, str]:
        return {"domain": ioc.value, "json": "1"}

    def build(self, ioc: IoC, payload: _Payload) -> Finding:
        entries = self.entries(payload)
        if not entries:
            return self.not_found(ioc, raw=payload.raw)
        return self.finding(
            ioc,
            facts=[fact("Subdomains", len(entries))],
            tags=entries,
            raw=payload.raw,
        )


class IPReputationProvider(_C99):
    """IP Reputation/Malicious IP Checker: is the address on known bad lists?"""

    name: ClassVar[str] = "c99_ip_reputation"
    display_name: ClassVar[str] = "c99 IP Reputation"
    about: ClassVar[str] = "checks the IP reputation via c99.nl (credit-metered)"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4, IoCType.IPV6})
    cache_ttl: ClassVar[timedelta] = timedelta(hours=6)
    endpoint: ClassVar[str] = "ipreputation"

    def query(self, ioc: IoC) -> dict[str, str]:
        return {"host": ioc.value, "json": "1"}

    _LISTING_KEYS: ClassVar[tuple[str, ...]] = (
        "detections",
        "listed",
        "sources",
        "blacklists",
        "results",
    )

    def build(self, ioc: IoC, payload: _Payload) -> Finding:
        if payload.data:
            listings = _list_from(payload.data, self._LISTING_KEYS)
        else:
            listings = [line for line in payload.text.splitlines() if line.strip()][:100]
        verdict = Verdict.SUSPICIOUS if listings else Verdict.UNKNOWN
        return self.finding(
            ioc,
            verdict=verdict,
            facts=[
                fact("Listed by", len(listings)),
                fact("Reputation", payload.data.get("reputation")),
                fact("Status", payload.data.get("status")),
            ],
            tags=listings,
            raw=payload.raw,
        )


class PhoneProvider(_C99):
    """Phone Lookup: validity, country and carrier for a number in E.164 form."""

    name: ClassVar[str] = "c99_phone"
    display_name: ClassVar[str] = "c99 Phone Lookup"
    about: ClassVar[str] = (
        "validates the phone number and reports its country and carrier via c99.nl"
    )
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.PHONE})
    default_tlp: ClassVar[TLP] = TLP.AMBER  # personal data
    cache_ttl: ClassVar[timedelta] = timedelta(days=7)
    endpoint: ClassVar[str] = "phonelookup"

    def query(self, ioc: IoC) -> dict[str, str]:
        return {"number": ioc.value}

    def build(self, ioc: IoC, payload: _Payload) -> Finding:
        if payload.data:
            facts = [
                fact(key.replace("_", " ").capitalize()[:40], value)
                for key, value in payload.data.items()
                if key != "success" and isinstance(value, (str, int, float, bool))
            ]
            return self.finding(ioc, facts=facts, raw=payload.raw)
        facts = _pairs(payload.text.splitlines())
        if not facts:
            return self.not_found(ioc, raw=payload.raw)
        return self.finding(ioc, facts=facts, raw=payload.raw)


class WAFProvider(_C99):
    """Firewall Technology (WAF) Detector: is the site behind a known WAF?"""

    name: ClassVar[str] = "c99_waf"
    display_name: ClassVar[str] = "c99 WAF Detector"
    about: ClassVar[str] = "detects whether the URL is behind a web application firewall via c99.nl"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.URL})
    cache_ttl: ClassVar[timedelta] = timedelta(hours=24)
    timeout_seconds: ClassVar[float] = 30.0
    endpoint: ClassVar[str] = "firewalldetector"

    def query(self, ioc: IoC) -> dict[str, str]:
        return {"url": ioc.value}

    def build(self, ioc: IoC, payload: _Payload) -> Finding:
        if payload.data:
            names = self.entries(payload)
            return self.finding(
                ioc,
                facts=[fact("Firewall", ", ".join(names[:5]))] if names else [],
                tags=names,
                raw=payload.raw,
            )
        answer = " ".join(payload.text.split())[:200]
        return self.finding(
            ioc,
            facts=[fact("Firewall", answer)],
            verdict=Verdict.UNKNOWN,
            raw=payload.raw,
        )


class HostToIPProvider(_C99):
    """Host to IP: the server address behind a hostname."""

    name: ClassVar[str] = "c99_host2ip"
    display_name: ClassVar[str] = "c99 Host to IP"
    about: ClassVar[str] = "resolves the domain to its IP addresses via c99.nl"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.DOMAIN})
    cache_ttl: ClassVar[timedelta] = timedelta(hours=1)
    endpoint: ClassVar[str] = "host2ip"

    def query(self, ioc: IoC) -> dict[str, str]:
        return {"host": ioc.value}

    def build(self, ioc: IoC, payload: _Payload) -> Finding:
        entries = self.entries(payload)
        if not entries:
            return self.not_found(ioc, raw=payload.raw)
        return self.finding(
            ioc,
            facts=[fact("IP addresses", ", ".join(entries[:5]))],
            tags=entries,
            raw=payload.raw,
        )


class IPToDomainsProvider(_C99):
    """IP 2 Domains: reverse-IP lookup, the domains hosted on an address."""

    name: ClassVar[str] = "c99_ip2domains"
    display_name: ClassVar[str] = "c99 IP to Domains"
    about: ClassVar[str] = "lists the domains hosted on the IP via c99.nl"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4, IoCType.IPV6})
    cache_ttl: ClassVar[timedelta] = timedelta(hours=24)
    timeout_seconds: ClassVar[float] = 30.0
    endpoint: ClassVar[str] = "ip2domains"

    def query(self, ioc: IoC) -> dict[str, str]:
        return {"ip": ioc.value}

    def build(self, ioc: IoC, payload: _Payload) -> Finding:
        entries = self.entries(payload)
        if not entries:
            return self.not_found(ioc, raw=payload.raw)
        return self.finding(
            ioc,
            facts=[fact("Domains", len(entries))],
            tags=entries,
            raw=payload.raw,
        )


class WhoisProvider(_C99):
    """Whois Checker: registration data for a domain."""

    name: ClassVar[str] = "c99_whois"
    display_name: ClassVar[str] = "c99 WHOIS"
    about: ClassVar[str] = "returns WHOIS registration data for the domain via c99.nl"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.DOMAIN})
    cache_ttl: ClassVar[timedelta] = timedelta(hours=24)
    endpoint: ClassVar[str] = "whois"

    _LABELS: ClassVar[dict[str, str]] = {
        "registrar": "Registrar",
        "registrar_url": "Registrar URL",
        "creation_date": "Created",
        "created": "Created",
        "updated_date": "Updated",
        "expiration_date": "Expires",
        "expires": "Expires",
        "status": "Status",
        "name_servers": "Name servers",
        "nameservers": "Name servers",
        "registrant": "Registrant",
        "org": "Registrant",
        "country": "Country",
        "dnssec": "DNSSEC",
    }

    def query(self, ioc: IoC) -> dict[str, str]:
        return {"domain": ioc.value, "json": "1"}

    def build(self, ioc: IoC, payload: _Payload) -> Finding:
        if not payload.data:
            text_pairs = _pairs(payload.text.splitlines())
            if not text_pairs:
                return self.not_found(ioc, raw=payload.raw)
            return self.finding(ioc, facts=text_pairs, raw=payload.raw)
        facts: list[Fact] = []
        for key, label in self._LABELS.items():
            if key in payload.data:
                values = _strings(payload.data[key])
                if values:
                    facts.append(fact(label, ", ".join(values)[:300]))
        if not facts:
            return self.not_found(ioc, raw=payload.raw)
        return self.finding(ioc, facts=facts, raw=payload.raw)


class TorCheckerProvider(_C99):
    """TOR Checker: is this address a Tor exit node?"""

    name: ClassVar[str] = "c99_tor"
    display_name: ClassVar[str] = "c99 Tor Checker"
    about: ClassVar[str] = "checks whether the IP is a known Tor exit node via c99.nl"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4})
    cache_ttl: ClassVar[timedelta] = timedelta(hours=1)
    endpoint: ClassVar[str] = "torchecker"

    def query(self, ioc: IoC) -> dict[str, str]:
        return {"ip": ioc.value}

    def build(self, ioc: IoC, payload: _Payload) -> Finding:
        answer = " ".join(payload.text.split()).lower()
        if payload.data:
            answer = " ".join(_strings(payload.data)).lower()
        if not answer:
            return self.not_found(ioc, raw=payload.raw)
        is_tor = answer.startswith("yes") or " is a tor" in answer or answer == "true"
        return self.finding(
            ioc,
            verdict=Verdict.SUSPICIOUS if is_tor else Verdict.UNKNOWN,
            facts=[fact("Tor exit node", "yes" if is_tor else "no")],
            raw=payload.raw,
        )


__all__ = [
    "HostToIPProvider",
    "IPReputationProvider",
    "IPToDomainsProvider",
    "PhoneProvider",
    "SubdomainProvider",
    "TorCheckerProvider",
    "WAFProvider",
    "WhoisProvider",
]
