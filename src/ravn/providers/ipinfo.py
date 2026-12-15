"""ipinfo: network owner (ASN, organisation) and country for an IP address.

API docs: https://ipinfo.io/developers/lite-api · https://ipinfo.io/developers/max-api
Mode:     lookup
Client:   ipinfo, the official SDK (Apache-2.0). Its asynchronous handler runs on the event
          loop, so no thread hop is needed. Only the `lite` tier is implemented; `max` is
          phase 2 (TODO).
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import timedelta
from typing import Any, ClassVar
from urllib.parse import quote

import ipinfo
from ipinfo.error import APIError as IpinfoAPIError
from ipinfo.exceptions import RequestQuotaExceededError, TimeoutExceededError

from ravn.core.models import Finding, IoC, IoCType
from ravn.core.ratelimit import RateLimit
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, ProviderError, fact

UI_URL = "https://ipinfo.io/"
_IPINFO_NOT_FOUND = 404
_IPINFO_UNAUTHENTICATED = frozenset({401, 403})


class IPinfoProvider(BaseProvider):
    name: ClassVar[str] = "ipinfo"
    display_name: ClassVar[str] = "ipinfo"
    about: ClassVar[str] = "returns geolocation, ASN and organisation for the IP via ipinfo"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4, IoCType.IPV6})
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    rate_limit: ClassVar[RateLimit] = RateLimit(per_second=10)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=24)

    credential_attr: ClassVar[str] = "ipinfo_token"
    base_urls: ClassVar[tuple[str, ...]] = ("https://ipinfo.io/",)
    """Only for the reachability check: the SDK owns the request path (ravn/health.py)."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._sdk: ipinfo.AsyncHandlerLite | None = None

    @property
    def sdk(self) -> ipinfo.AsyncHandlerLite:
        """The SDK handler. It is built on first use so that a disabled source allocates nothing."""
        if self._sdk is None:
            self._sdk = ipinfo.AsyncHandlerLite(self.secret(self.settings.ipinfo_token))
        return self._sdk

    async def aclose(self) -> None:
        if self._sdk is not None:
            await self._sdk.deinit()

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        if self.settings.ipinfo_tier != "lite":
            return self.error(ioc, "this tier is not supported yet")
        try:
            details = await self.sdk_await(self.sdk.getDetails, ioc.value)
        except RequestQuotaExceededError as exc:
            raise ProviderError("rate limited by the source") from exc
        except TimeoutExceededError as exc:
            raise TimeoutError("ipinfo timed out") from exc
        except IpinfoAPIError as exc:
            if exc.error_code == _IPINFO_NOT_FOUND:
                return self.not_found(ioc)
            if exc.error_code in _IPINFO_UNAUTHENTICATED:
                raise ProviderError("authentication failed (check the API token)") from exc
            raise ProviderError("unexpected response from the source") from exc
        data: dict[str, Any] = dict(details.all)
        if data.get("bogon"):
            return self.not_found(ioc, raw=data)
        return self.finding(
            ioc,
            facts=[
                fact("ASN", data.get("asn")),
                fact("Network owner", data.get("as_name")),
                fact("Owner domain", data.get("as_domain")),
                fact("Country", data.get("country") or data.get("country_code")),
            ],
            links=[f"{UI_URL}{quote(ioc.value, safe='')}"],
            raw=data,
        )
