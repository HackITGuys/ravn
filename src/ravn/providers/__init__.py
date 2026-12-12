"""Provider registry. Every source Ravn can ask (docs/providers.md)."""

from __future__ import annotations

import httpx

from ravn.config import Settings
from ravn.core.cache import Cache
from ravn.core.lookups import ProviderInfo
from ravn.intel.store import IntelStore
from ravn.providers.abusech import (
    MalwareBazaarProvider,
    ThreatFoxProvider,
    URLhausProvider,
    YARAifyProvider,
)
from ravn.providers.abuseipdb import AbuseIPDBProvider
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
from ravn.providers.ipinfo import IPinfoProvider
from ravn.providers.local import AttackProvider, LocalIntelProvider
from ravn.providers.misp import MISPProvider
from ravn.providers.otx import OTXProvider
from ravn.providers.shodan import ShodanProvider
from ravn.providers.urlquery import URLqueryProvider
from ravn.providers.urlscan import URLscanProvider
from ravn.providers.virustotal import VirusTotalProvider
from ravn.providers.vulnerabilities import (
    CISAKEVProvider,
    EPSSProvider,
    NVDProvider,
    VulnCheckProvider,
)

PROVIDERS: dict[str, type[BaseProvider]] = {
    cls.name: cls
    for cls in (
        LocalIntelProvider,
        AttackProvider,
        AbuseIPDBProvider,
        SubdomainProvider,
        IPReputationProvider,
        PhoneProvider,
        WAFProvider,
        HostToIPProvider,
        IPToDomainsProvider,
        WhoisProvider,
        TorCheckerProvider,
        IPinfoProvider,
        ShodanProvider,
        URLhausProvider,
        ThreatFoxProvider,
        MalwareBazaarProvider,
        YARAifyProvider,
        OTXProvider,
        MISPProvider,
        URLscanProvider,
        URLqueryProvider,
        VirusTotalProvider,
        NVDProvider,
        VulnCheckProvider,
        EPSSProvider,
        CISAKEVProvider,
    )
}


def provider_info() -> dict[str, ProviderInfo]:
    """What task validation needs to know about every provider class."""
    return {
        name: ProviderInfo(
            ioc_types=cls.ioc_types,
            supports_lookup=cls.supports_lookup,
            supports_submit=cls.supports_submit,
        )
        for name, cls in PROVIDERS.items()
    }


def build_providers(
    settings: Settings,
    client: httpx.AsyncClient,
    *,
    cache: Cache | None,
    store: IntelStore | None,
) -> dict[str, BaseProvider]:
    """One instance per enabled provider (RAVN_PROVIDERS_DISABLED switches providers off)."""
    return {
        name: cls(settings, client, cache=cache, store=store)
        for name, cls in PROVIDERS.items()
        if name not in settings.disabled_providers
    }
