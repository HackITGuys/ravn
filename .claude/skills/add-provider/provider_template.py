"""Example provider: TODO one line on what this source tells us.

API docs: TODO https://docs.example.com/api
Mode:     lookup (add `submit()` only if the source accepts submissions)
Client:   httpx (TODO, or "<sdk> (<licence>)" per ADR-0003)
Requirements: FR-ENG-02, FR-ENG-03, FR-ENG-09, NFR-SEC-02

Template from .claude/skills/add-provider. Replace every `Example`/`example` and every TODO.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import timedelta
from typing import Any, ClassVar
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict

from ravn.core.models import Finding, IoC, IoCType, Verdict
from ravn.core.ratelimit import RateLimit
from ravn.i18n import N_
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, fact

BASE_URL = "https://api.example.com/v1/"  # TODO
UI_URL = "https://www.example.com/check/"  # TODO: provider web UI, used for deep links

# Verdict thresholds on the source's own score (TODO: justify from the vendor docs).
MALICIOUS_AT = 75
SUSPICIOUS_AT = 25


class _ExampleResponse(BaseModel):
    """Only the fields Ravn uses. Everything in here is untrusted data."""

    model_config = ConfigDict(extra="ignore")

    score: int  # TODO
    reports: int = 0
    country: str | None = None
    tags: list[str] = []


class ExampleProvider(BaseProvider):
    """TODO: what the source tells us, in one sentence."""

    name: ClassVar[str] = "example"
    display_name: ClassVar[str] = "Example"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4, IoCType.IPV6})
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    discloses_query: ClassVar[bool] = False
    rate_limit: ClassVar[RateLimit] = RateLimit(per_minute=60, per_day=1_000)  # TODO: vendor limits
    cache_ttl: ClassVar[timedelta] = timedelta(hours=6)
    base_urls: ClassVar[tuple[str, ...]] = (BASE_URL,)

    def is_configured(self) -> bool:
        return self.settings.example_api_key is not None

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        response = await self.http.get(  # self.http enforces base_urls (SSRF guard)
            f"{BASE_URL}ip/{quote(ioc.value, safe='')}",
            headers={"Key": self.secret(self.settings.example_api_key)},  # never in the URL
        )
        if response.status_code == 404:
            return self.not_found(ioc)
        response.raise_for_status()  # turned into an error finding by run_lookup()

        data = _ExampleResponse.model_validate(response.json())
        return self.finding(
            ioc,
            verdict=_verdict(data.score),
            score=data.score,
            facts=[
                fact(N_("Score"), data.score),
                fact(N_("Reports"), data.reports),
                fact(N_("Country"), data.country),  # empty values are dropped
            ],
            tags=data.tags,
            links=[f"{UI_URL}{quote(ioc.value, safe='')}"],
            raw=response.json(),
        )


def _verdict(score: int) -> Verdict:
    if score >= MALICIOUS_AT:
        return Verdict.MALICIOUS
    if score >= SUSPICIOUS_AT:
        return Verdict.SUSPICIOUS
    return Verdict.UNKNOWN  # a low score is not evidence of being harmless
