"""Library-backed providers (ADR-0029): official client libraries for the complex APIs.

A provider file with `library: <name>` is served by the adapter registered here instead of the
REST path template. The adapter keeps the same contract as `ProviderClient.query`: it takes the
definition, the key from `key_env` (None = not configured) and one indicator, and returns one
`ProviderEntry` — never an exception, never the key. Official libraries are synchronous, so
every call runs in a worker thread via `asyncio.to_thread`.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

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


async def _shodan_query(definition: Any, key: str | None, ioc: IoC) -> ProviderEntry:
    """Shodan via the official `shodan` client (achillean/shodan-python, ADR-0029).

    IPs get a host lookup plus reverse DNS; domains get their DNS record set plus the
    resolved addresses — the OSINT surface beyond the plain host endpoint. Enrichment only:
    no verdict is extracted (the REST provider behaved the same).
    """
    if definition.key_env and key is None:
        return _not_configured(definition, ioc, definition.key_env)

    import shodan

    api = shodan.Shodan(key)

    try:
        if ioc.type in (IoCType.IPV4, IoCType.IPV6):
            host = await asyncio.to_thread(api.host, ioc.value)
            reverse = await asyncio.to_thread(api.reverse, [ioc.value])
            data = {"host": host, "reverse_dns": reverse.get(ioc.value, [])}
        elif ioc.type == IoCType.DOMAIN:
            dns = await asyncio.to_thread(api.dns.domain, ioc.value)
            resolved = await asyncio.to_thread(api.resolve, [ioc.value])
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
    The verdict still comes from the provider file's verdict_path/verdict_thresholds."""
    if definition.key_env and key is None:
        return _not_configured(definition, ioc, definition.key_env)

    import vt

    from ravn.core.providers import ProviderClient  # lazy: providers imports this module

    path = _VT_PATHS.get(ioc.type)
    if path is None:
        return _entry(definition, ioc, "error", f"virustotal library answers no {ioc.type.value}")
    value = vt.url_id(ioc.value) if ioc.type == IoCType.URL else ioc.value
    client = vt.Client(key)

    try:
        obj = await asyncio.to_thread(client.get_object, path, value)
        data = obj.to_dict()
    except vt.APIError as exc:
        message = str(exc)
        if "NotFound" in message or "404" in message:
            return _entry(definition, ioc, "http", f"HTTP 404: {message}")
        return _entry(definition, ioc, "error", message)
    except Exception as exc:  # network failures from requests, etc.
        return _entry(definition, ioc, "unreachable", str(exc))

    verdict = ProviderClient._verdict_of(definition, data)
    return _entry(definition, ioc, "ok", data=data, verdict=verdict)


LIBRARIES: dict[str, LibraryQuery] = {
    "shodan": _shodan_query,
    "virustotal": _virustotal_query,
}
