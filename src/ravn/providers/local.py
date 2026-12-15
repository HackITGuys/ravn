"""Pseudo-providers backed by the local intel store (ADR-0004).

- `local_intel`: indicators from TAXII collections, MISP feeds and imports. One finding per
  feed, each with that feed's TLP.
- `attack`: the MITRE ATT&CK knowledge base loaded from a feed with `purpose: attack`.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Mapping
from datetime import timedelta
from typing import Any, ClassVar

from ravn.core.models import Finding, IoC, IoCType
from ravn.intel.store import IntelStore, StoredIndicator, StoredObject
from ravn.intel.tlp import TLP
from ravn.providers.base import BaseProvider, fact

_CITATION = re.compile(r"\(Citation:[^)]*\)")
_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
DESCRIPTION_LENGTH = 400

_TYPE_LABELS = {
    "attack-pattern": "Technique",
    "x-mitre-tactic": "Tactic",
    "intrusion-set": "Group",
    "malware": "Software (malware)",
    "tool": "Software (tool)",
    "course-of-action": "Mitigation",
    "campaign": "Campaign",
    "x-mitre-data-source": "Data source",
}


class _StoreProvider(BaseProvider):
    cache_ttl: ClassVar[timedelta] = timedelta(0)  # local data: nothing to cache

    def is_configured(self) -> bool:
        return self.store is not None

    def _store(self) -> IntelStore:
        if self.store is None:
            raise ValueError("no intel store")
        return self.store


class LocalIntelProvider(_StoreProvider):
    name: ClassVar[str] = "local_intel"
    display_name: ClassVar[str] = "Local intel"
    about: ClassVar[str] = "checks the indicator in the local intel store (feeds and imports)"
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset(IoCType) - {IoCType.TEXT, IoCType.ATTACK}
    default_tlp: ClassVar[TLP] = TLP.AMBER

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        matches = await self._store().lookup(ioc)
        if not matches:
            return self.not_found(ioc)
        return self._summarise(ioc, matches)

    async def run(
        self, ioc: IoC, params: Mapping[str, Any], *, use_cache: bool = True
    ) -> list[Finding]:
        # The local intel store is in-process and always fresh, so it ignores `use_cache`;
        # the engine's reply cache still applies on top.
        if not self.is_configured():
            return [self.skipped(ioc, "not configured")]
        matches = await self._store().lookup(ioc)
        if not matches:
            return [self.not_found(ioc)]
        by_feed: dict[str, list[StoredIndicator]] = defaultdict(list)
        for match in matches:
            by_feed[match.feed].append(match)
        return [self._summarise(ioc, group) for group in by_feed.values()]

    def _summarise(self, ioc: IoC, matches: list[StoredIndicator]) -> Finding:
        verdict = max((m.verdict for m in matches), key=lambda v: v.severity)
        feeds = sorted({m.feed for m in matches})
        return self.finding(
            ioc,
            verdict=verdict,
            tlp=TLP.most_restrictive((m.tlp for m in matches), self.tlp),
            facts=[
                fact("Seen in feed", ", ".join(feeds)),
                fact("Description", " · ".join(m.label for m in matches[:3] if m.label)),
                fact(
                    "Valid until",
                    min((m.valid_until for m in matches if m.valid_until), default=None),
                ),
            ],
            raw={
                "matches": [
                    {
                        "feed": m.feed,
                        "tlp": m.tlp.value,
                        "verdict": m.verdict.value,
                        "label": m.label,
                        "source_ref": m.source_ref,
                    }
                    for m in matches
                ]
            },
        )


class AttackProvider(_StoreProvider):
    name: ClassVar[str] = "attack"
    display_name: ClassVar[str] = "MITRE ATT&CK"
    about: ClassVar[str] = (
        "answers MITRE ATT&CK IDs from the local ATT&CK knowledge base, loaded from its TAXII feed"
    )
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.ATTACK, IoCType.TEXT})
    default_tlp: ClassVar[TLP] = TLP.CLEAR

    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding:
        store = self._store()
        if not await store.has_objects():
            return self.error(ioc, "the ATT&CK knowledge base is not loaded yet (see feeds)")
        objects = await store.find_objects(ioc.value, limit=5)
        if not objects:
            return self.not_found(ioc)
        best = objects[0]
        payload = best.payload
        others = ", ".join(f"{o.external_id} {o.name}" for o in objects[1:] if o.external_id)
        return self.finding(
            ioc,
            tlp=best.tlp,
            facts=[
                fact(
                    "Type",
                    _TYPE_LABELS.get(best.type, best.type),
                ),
                fact("ID", best.external_id),
                fact("Name", best.name),
                fact(
                    "Tactics",
                    ", ".join(
                        p.get("phase_name", "")
                        for p in payload.get("kill_chain_phases") or []
                        if isinstance(p, dict)
                    ),
                ),
                fact("Platforms", ", ".join(payload.get("x_mitre_platforms") or [])),
                fact("Aliases", ", ".join((payload.get("aliases") or [])[:8])),
                fact("Description", _description(payload.get("description"))),
                fact("Other matches", others),
            ],
            links=_links(best),
            raw=payload,
        )


def _description(text: object) -> str | None:
    if not isinstance(text, str):
        return None
    text = _LINK.sub(r"\1", _CITATION.sub("", text))
    text = " ".join(text.split())
    return text if len(text) <= DESCRIPTION_LENGTH else text[: DESCRIPTION_LENGTH - 1] + "…"


def _links(obj: StoredObject) -> list[str]:
    for ref in obj.payload.get("external_references") or []:
        if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
            url = ref.get("url")
            if isinstance(url, str) and url.startswith("https://attack.mitre.org/"):
                return [url]
    return []
