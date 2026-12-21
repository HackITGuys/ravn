"""Library-backed providers (ADR-0029): official client libraries for the complex APIs.

A provider file with `library: <name>` is served by the adapter registered here instead of the
REST path template. The adapter keeps the same contract as `ProviderClient.query`: it takes the
definition, the key from `key_env` (None = not configured) and one indicator, and returns one
`ProviderEntry` — never an exception, never the key. Synchronous libraries (shodan, requests-based)
run in a worker thread via `asyncio.to_thread`; vt-py is aiohttp-based and must run on the event
loop itself, because its sync wrappers bind the connector to one loop and execute on another.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import quote

import httpx

from ravn.core.models import IoC, IoCType, ProviderEntry, Verdict
from ravn.util import utcnow

LibraryQuery = Callable[[Any, str | None, IoC], Awaitable[ProviderEntry]]
"""(definition, key, ioc) -> entry; key None means not_configured."""


def _entry(
    definition: Any,
    ioc: IoC,
    status: str,
    error: str | None = None,
    data: Any = None,
    verdict: Verdict = Verdict.UNKNOWN,
) -> ProviderEntry:
    return ProviderEntry(
        provider=definition.name,
        ioc=ioc,
        status=status,
        verdict=verdict,
        data=data,
        error=error,
        fetched_at=utcnow(),
    )


def _not_configured(definition: Any, ioc: IoC, key_env: str) -> ProviderEntry:
    return _entry(definition, ioc, "not_configured", f"{key_env} is not set")


async def _shodan_rest(
    definition: Any, key: str | None, ioc: IoC, path: str, param_name: str
) -> Any:
    """One Shodan REST call the client library does not expose (ADR-0029 §5 fallback):
    plain httpx GET against the provider's https base_url, key in the `key` query param.
    shodan 1.31.0 has no `reverse`/`resolve` methods — only the `/dns/reverse` and
    `/dns/resolve` REST endpoints answer those lookups."""
    url = definition.url_for_path(path, ioc, key)
    separator = "&" if "?" in url else "?"
    url = f"{url}{separator}{param_name}={quote(ioc.value, safe='')}"
    async with httpx.AsyncClient(timeout=definition.timeout_seconds) as http:
        response = await http.get(url)
    response.raise_for_status()
    return response.json()


async def _shodan_query(definition: Any, key: str | None, ioc: IoC) -> ProviderEntry:
    """Shodan via the official `shodan` client (achillean/shodan-python, ADR-0029).

    IPs get a host lookup plus reverse DNS; domains get their DNS record set plus the
    resolved addresses; a CIDR block gets one whole-range `net:` search — the entire block
    in a single query, at query-credit cost (ADR-0030). Enrichment only: no verdict is
    extracted (the REST provider behaved the same). The library answers `host`,
    `dns.domain_info` and `search`; the `/dns/reverse` and `/dns/resolve` calls go through
    `_shodan_rest` (ADR-0029 §5 fallback, noted in providers/shodan.yaml).
    """
    if definition.key_env and key is None:
        return _not_configured(definition, ioc, definition.key_env)

    import shodan

    api = shodan.Shodan(key)

    try:
        if ioc.type is IoCType.CIDR:
            data = await asyncio.to_thread(api.search, f"net:{ioc.value}")
        elif ioc.type in (IoCType.IPV4, IoCType.IPV6):
            host = await asyncio.to_thread(api.host, ioc.value)
            reverse = await _shodan_rest(definition, key, ioc, "/dns/reverse", "ips")
            data = {"host": host, "reverse_dns": reverse.get(ioc.value, [])}
        elif ioc.type == IoCType.DOMAIN:
            dns = await asyncio.to_thread(api.dns.domain_info, ioc.value)
            resolved = await _shodan_rest(definition, key, ioc, "/dns/resolve", "hostnames")
            data = {"dns": dns, "resolved": resolved.get(ioc.value)}
        else:
            return _entry(definition, ioc, "error", f"shodan library answers no {ioc.type.value}")
    except shodan.APIError as exc:
        message = str(exc)
        if "404" in message:
            return _entry(definition, ioc, "http", f"HTTP 404: {message}")
        if "timed out" in message.lower():
            return _entry(definition, ioc, "timeout", message)
        return _entry(definition, ioc, "error", message)
    except httpx.HTTPStatusError as exc:
        return _entry(definition, ioc, "http", f"HTTP {exc.response.status_code}")
    except httpx.TimeoutException:
        return _entry(definition, ioc, "timeout", "timeout")
    except Exception as exc:  # network failures from requests, etc.
        return _entry(definition, ioc, "unreachable", str(exc))

    return _entry(definition, ioc, "ok", data=data)


_VT_PATHS = {
    IoCType.IPV4: "/ip_addresses/{}",
    IoCType.IPV6: "/ip_addresses/{}",
    IoCType.DOMAIN: "/domains/{}",
    IoCType.URL: "/urls/{}",
    IoCType.MD5: "/files/{}",
    IoCType.SHA1: "/files/{}",
    IoCType.SHA256: "/files/{}",
    IoCType.SHA512: "/files/{}",
}


async def _virustotal_query(definition: Any, key: str | None, ioc: IoC) -> ProviderEntry:
    """VirusTotal v3 via the official `vt` client (vt-py, ADR-0029). Unlike the REST template,
    the library can also answer `url` — VT identifies URLs by `vt.url_id()`, not the raw URL.
    The verdict still comes from the provider file's verdict_path/verdict_thresholds.
    vt-py is async-native (aiohttp), so the client is created and awaited on the running
    event loop — never in a worker thread (see `_call`)."""
    if definition.key_env and key is None:
        return _not_configured(definition, ioc, definition.key_env)

    import vt

    from ravn.core.providers import ProviderClient  # lazy: providers imports this module

    path = _VT_PATHS.get(ioc.type)
    if path is None:
        return _entry(definition, ioc, "error", f"virustotal library answers no {ioc.type.value}")
    value = vt.url_id(ioc.value) if ioc.type == IoCType.URL else ioc.value

    async def _call() -> Any:
        # vt-py is aiohttp-based: its sync wrappers (make_sync) run the request on whatever
        # loop is current in the calling thread, while the TCPConnector is bound to the loop
        # that was current at construction — calling them via asyncio.to_thread yields
        # "attached to a different loop" / "Timeout context manager should be used inside a
        # task". So construct the client on the running loop and await the async API.
        client = vt.Client(key, timeout=int(definition.timeout_seconds))
        try:
            obj = await client.get_object_async(path, value)
            return obj.to_dict()
        finally:
            await client.close_async()  # closes the session and its owned connector

    try:
        data = await _call()
    except vt.APIError as exc:
        message = str(exc)
        if "NotFound" in message or "404" in message:
            return _entry(definition, ioc, "http", f"HTTP 404: {message}")
        return _entry(definition, ioc, "error", message)
    except TimeoutError:  # aiohttp raises asyncio.TimeoutError (== TimeoutError) on timeout
        return _entry(definition, ioc, "timeout", "timeout")
    except Exception as exc:  # aiohttp network failures, etc.
        return _entry(definition, ioc, "unreachable", str(exc))

    verdict = ProviderClient._verdict_of(definition, data)
    return _entry(definition, ioc, "ok", data=data, verdict=verdict)


LIBRARIES: dict[str, LibraryQuery] = {
    "shodan": _shodan_query,
    "virustotal": _virustotal_query,
}
