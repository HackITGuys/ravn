"""MISP (our instance): attribute search for any indicator.

API docs: https://www.misp-project.org/openapi/
Mode:     lookup (adding events and sightings is phase 2)
Client:   httpx (MISP's REST API is simple; pymisp is not needed for search)
TLP:      from the attribute's and event's `tlp:*` tags; untagged data gets the provider's
          TLP (AMBER by default). Results are split into one finding per TLP, so a GREEN
          channel still sees the GREEN hits when there are AMBER ones too.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping, Sequence
from datetime import timedelta
from typing import Any, ClassVar

import httpx

from ravn import USER_AGENT
from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.intel.tlp import TLP, tlp_from_misp_tags
from ravn.providers.base import BaseProvider, ProviderHTTP, fact

MAX_ATTRIBUTES = 50


class MISPProvider(BaseProvider):
    name: ClassVar[str] = "misp"
    display_name: ClassVar[str] = "MISP"
    about: ClassVar[str] = "searches our MISP instance attributes for the indicator"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset(IoCType) - {IoCType.TEXT, IoCType.ATTACK}
    default_tlp: ClassVar[TLP] = TLP.AMBER
    rate_limit: ClassVar[RateLimit] = RateLimit(per_second=5)
    cache_ttl: ClassVar[timedelta] = timedelta(minutes=15)

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._own_client: httpx.AsyncClient | None = None
        if self.settings.misp_url and not self.settings.misp_verify_tls:
            self._own_client = httpx.AsyncClient(
                verify=False,  # noqa: S501 - opt-in for self-hosted MISP (NFR-SEC-05)
                follow_redirects=False,
                headers={"User-Agent": USER_AGENT},
            )
            self.http = ProviderHTTP(
                self._own_client,
                self.allowed_base_urls(),
                self.limiter,
            )

    def allowed_base_urls(self) -> Sequence[str]:
        return (self.settings.misp_url,) if self.settings.misp_url else ()

    credential_attr: ClassVar[str] = "misp_api_key"
    required_settings: ClassVar[tuple[str, ...]] = ("misp_url",)

    async def aclose(self) -> None:
        if self._own_client is not None:
            await self._own_client.aclose()

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        base = str(self.settings.misp_url)
        response = await self.http.post(
            f"{base}attributes/restSearch",
            json={
                "returnFormat": "json",
                "value": ioc.value,
                "limit": MAX_ATTRIBUTES,
                "includeEventTags": True,
            },
            headers={
                "Authorization": self.secret(self.settings.misp_api_key),
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )
        response.raise_for_status()
        body: dict[str, Any] = response.json()
        attributes: list[dict[str, Any]] = (body.get("response") or {}).get("Attribute") or []
        if not attributes:
            return self.not_found(ioc, raw=body)
        return self._summarise(
            ioc,
            attributes,
            TLP.most_restrictive((self._attribute_tlp(a) for a in attributes), self.tlp),
            raw=body,
        )

    async def run(
        self, ioc: IoC, params: Mapping[str, Any], *, use_cache: bool = True
    ) -> list[Finding]:
        combined = await self.run_lookup(ioc, params, use_cache=use_cache)
        # The finding stores the entire original response (ADR-0017); the TLP split reads
        # the attribute list back out of it.
        attributes = (combined.raw.get("response") or {}).get("Attribute")
        if combined.status != "ok" or not isinstance(attributes, list):
            return [combined]
        groups: dict[TLP, list[dict[str, Any]]] = defaultdict(list)
        for attribute in attributes:
            groups[self._attribute_tlp(attribute)].append(attribute)
        findings = [
            self._summarise(ioc, group, tlp, raw=combined.raw)
            for tlp, group in sorted(groups.items())
        ]
        return [f.model_copy(update={"cached": combined.cached}) for f in findings]

    def _attribute_tlp(self, attribute: Mapping[str, Any]) -> TLP:
        tags = [str(t.get("name", "")) for t in attribute.get("Tag") or [] if isinstance(t, dict)]
        return tlp_from_misp_tags(tags) or self.tlp

    def _summarise(
        self, ioc: IoC, attributes: list[dict[str, Any]], tlp: TLP, *, raw: dict[str, Any]
    ) -> Finding:
        events: dict[str, str] = {}
        for attribute in attributes:
            event = attribute.get("Event") or {}
            events.setdefault(str(attribute.get("event_id", "")), str(event.get("info", "")))
        actionable = any(a.get("to_ids") for a in attributes)
        tags = sorted(
            {
                str(t.get("name"))
                for a in attributes
                for t in a.get("Tag") or []
                if isinstance(t, dict) and not str(t.get("name", "")).lower().startswith("tlp:")
            }
        )
        base = str(self.settings.misp_url)
        return self.finding(
            ioc,
            verdict=Verdict.MALICIOUS if actionable else Verdict.SUSPICIOUS,
            tlp=tlp,
            facts=[
                fact("Events", len(events)),
                fact("Latest events", " · ".join(info for info in list(events.values())[:3])),
                fact("Types", ", ".join(sorted({str(a.get("type")) for a in attributes}))),
            ],
            tags=tags,
            links=[f"{base}events/view/{eid}" for eid in list(events)[:3] if eid.isdigit()],
            raw=raw,  # the entire original response
        )
