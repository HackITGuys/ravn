"""MISP formats: feeds (manifest.json + events), API sync, and event export (ADR-0004).

TLP comes from `tlp:*` tags on the event and the attribute; the most restrictive wins.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

import httpx

from ravn import __version__
from ravn.core.ioc import detect, normalise
from ravn.core.models import HASH_TYPES, IoCType, LookupResult, Verdict
from ravn.intel.store import StoredIndicator
from ravn.intel.tlp import TLP, misp_tag, tlp_from_misp_tags

MAX_EVENTS_PER_SYNC = 1_000
MAX_API_PAGES = 50
API_PAGE_SIZE = 1_000
FETCH_CONCURRENCY = 4

# MISP attribute types → IoC types. "ip-*" can be v4 or v6 and is detected per value.
_SIMPLE_TYPES: dict[str, IoCType | None] = {
    "ip-src": None,
    "ip-dst": None,
    "domain": IoCType.DOMAIN,
    "hostname": IoCType.DOMAIN,
    "url": IoCType.URL,
    "md5": IoCType.MD5,
    "sha1": IoCType.SHA1,
    "sha256": IoCType.SHA256,
    "sha512": IoCType.SHA512,
    "email": IoCType.EMAIL,
    "email-src": IoCType.EMAIL,
    "email-dst": IoCType.EMAIL,
    "btc": IoCType.BTC,
    "vulnerability": IoCType.CVE,
    "AS": IoCType.ASN,
}
# Composite types: which part (0 or 1, split on "|") holds which IoC.
_COMPOSITE_TYPES: dict[str, list[tuple[int, IoCType | None]]] = {
    "ip-src|port": [(0, None)],
    "ip-dst|port": [(0, None)],
    "hostname|port": [(0, IoCType.DOMAIN)],
    "domain|ip": [(0, IoCType.DOMAIN), (1, None)],
    "filename|md5": [(1, IoCType.MD5)],
    "filename|sha1": [(1, IoCType.SHA1)],
    "filename|sha256": [(1, IoCType.SHA256)],
    "filename|sha512": [(1, IoCType.SHA512)],
}
_EXPORT_TYPES = {
    IoCType.IPV4: "ip-dst",
    IoCType.IPV6: "ip-dst",
    IoCType.DOMAIN: "domain",
    IoCType.URL: "url",
    IoCType.MD5: "md5",
    IoCType.SHA1: "sha1",
    IoCType.SHA256: "sha256",
    IoCType.SHA512: "sha512",
    IoCType.EMAIL: "email",
    IoCType.BTC: "btc",
    IoCType.CVE: "vulnerability",
    IoCType.ASN: "AS",
}


def attribute_iocs(misp_type: str, value: str) -> list[tuple[IoCType, str]]:
    """Normalised IoCs in one MISP attribute (unknown types yield nothing)."""
    parts: list[tuple[str, IoCType | None]]
    if misp_type in _SIMPLE_TYPES:
        parts = [(value, _SIMPLE_TYPES[misp_type])]
    elif misp_type in _COMPOSITE_TYPES:
        pieces = value.split("|")
        parts = [(pieces[i], kind) for i, kind in _COMPOSITE_TYPES[misp_type] if i < len(pieces)]
    else:
        return []
    out: list[tuple[IoCType, str]] = []
    for raw, kind in parts:
        resolved = kind or detect(raw.strip())
        if resolved not in (IoCType.IPV4, IoCType.IPV6) and kind is None:
            continue
        if resolved is None:
            continue
        normalised = normalise(resolved, raw)
        if normalised is not None:
            out.append((resolved, normalised))
    return out


def _tag_names(tags: object) -> list[str]:
    if not isinstance(tags, list):
        return []
    return [str(t.get("name", "")) for t in tags if isinstance(t, Mapping)]


def event_indicators(
    event: Mapping[str, Any], *, feed: str, default_tlp: TLP
) -> list[StoredIndicator]:
    """Indicators of one MISP event (core format, with or without the "Event" wrapper)."""
    event = event.get("Event", event)
    event_tlp = tlp_from_misp_tags(_tag_names(event.get("Tag")))
    label = str(event.get("info", ""))[:200]
    attributes: list[Mapping[str, Any]] = list(event.get("Attribute") or [])
    for obj in event.get("Object") or []:
        if isinstance(obj, Mapping):
            attributes.extend(obj.get("Attribute") or [])
    out: list[StoredIndicator] = []
    for attribute in attributes:
        if not isinstance(attribute, Mapping):
            continue
        attr_tlp = tlp_from_misp_tags(_tag_names(attribute.get("Tag")))
        tlp = TLP.most_restrictive([t for t in (event_tlp, attr_tlp) if t], default_tlp)
        verdict = Verdict.MALICIOUS if attribute.get("to_ids") else Verdict.SUSPICIOUS
        for ioc_type, value in attribute_iocs(
            str(attribute.get("type", "")), str(attribute.get("value", ""))
        ):
            out.append(
                StoredIndicator(
                    feed=feed,
                    ioc_type=ioc_type,
                    value=value,
                    tlp=tlp,
                    verdict=verdict,
                    label=label,
                    source_ref=str(event.get("uuid") or "") or None,
                )
            )
    return out


async def sync_misp_feed(
    client: httpx.AsyncClient, url: str, *, feed: str, default_tlp: TLP, since: int
) -> tuple[list[StoredIndicator], int]:
    """New events of a MISP-format feed since timestamp `since`; returns (indicators, cursor)."""
    base = url.rstrip("/") + "/"
    response = await client.get(f"{base}manifest.json")
    response.raise_for_status()
    manifest: dict[str, Any] = response.json()
    fresh = sorted(
        (
            (int(meta.get("timestamp", 0)), uuid)
            for uuid, meta in manifest.items()
            if isinstance(meta, Mapping) and int(meta.get("timestamp", 0)) > since
        ),
    )[:MAX_EVENTS_PER_SYNC]
    semaphore = asyncio.Semaphore(FETCH_CONCURRENCY)

    async def fetch(uuid: str) -> list[StoredIndicator]:
        if not all(c.isalnum() or c == "-" for c in uuid):
            return []  # manifest keys are event UUIDs; anything else is not fetched
        async with semaphore:
            event_response = await client.get(f"{base}{uuid}.json")
        event_response.raise_for_status()
        return event_indicators(event_response.json(), feed=feed, default_tlp=default_tlp)

    batches = await asyncio.gather(*(fetch(uuid) for _, uuid in fresh))
    cursor = max((ts for ts, _ in fresh), default=since)
    return [i for batch in batches for i in batch], cursor


async def sync_misp_api(
    client: httpx.AsyncClient,
    url: str,
    api_key: str,
    *,
    feed: str,
    default_tlp: TLP,
    filters: Mapping[str, Any],
) -> list[StoredIndicator]:
    """Attributes from a MISP instance's restSearch, page by page."""
    base = url.rstrip("/") + "/"
    out: list[StoredIndicator] = []
    for page in range(1, MAX_API_PAGES + 1):
        response = await client.post(
            f"{base}attributes/restSearch",
            json={
                "returnFormat": "json",
                "includeEventTags": True,
                "limit": API_PAGE_SIZE,
                "page": page,
                **filters,
            },
            headers={"Authorization": api_key, "Accept": "application/json"},
        )
        response.raise_for_status()
        attributes = (response.json().get("response") or {}).get("Attribute") or []
        for attribute in attributes:
            tlp = tlp_from_misp_tags(_tag_names(attribute.get("Tag"))) or default_tlp
            label = str((attribute.get("Event") or {}).get("info", ""))[:200]
            verdict = Verdict.MALICIOUS if attribute.get("to_ids") else Verdict.SUSPICIOUS
            for ioc_type, value in attribute_iocs(
                str(attribute.get("type", "")), str(attribute.get("value", ""))
            ):
                out.append(
                    StoredIndicator(
                        feed=feed,
                        ioc_type=ioc_type,
                        value=value,
                        tlp=tlp,
                        verdict=verdict,
                        label=label,
                        source_ref=str(attribute.get("event_id") or ""),
                    )
                )
        if len(attributes) < API_PAGE_SIZE:
            break
    return out


def export_event(result: LookupResult) -> dict[str, Any]:
    """A task result as a MISP event in core format. Only visible findings are included."""
    ioc = result.ioc
    misp_type = _EXPORT_TYPES.get(ioc.type)
    attributes: list[dict[str, Any]] = []
    if misp_type:
        category = (
            "Payload delivery"
            if ioc.type in HASH_TYPES
            else ("External analysis" if ioc.type is IoCType.CVE else "Network activity")
        )
        attributes.append(
            {
                "type": misp_type,
                "category": category,
                "value": ioc.value,
                "to_ids": result.verdict is Verdict.MALICIOUS,
                "comment": f"Ravn verdict: {result.verdict.value}",
                "Tag": [{"name": misp_tag(result.tlp)}],
            }
        )
    summary = "\n".join(
        f"{f.provider_name}: {f.verdict.value} · "
        + " · ".join(f"{fact.label}: {fact.value}" for fact in f.facts)
        for f in result.findings
        if f.status == "ok"
    )
    if summary:
        attributes.append(
            {
                "type": "text",
                "category": "Other",
                "value": summary,
                "to_ids": False,
                "comment": "Ravn enrichment summary",
            }
        )
    return {
        "Event": {
            "info": f"Ravn enrichment: {ioc.value}",
            "date": datetime.now(UTC).strftime("%Y-%m-%d"),
            "threat_level_id": "4",
            "analysis": "2",
            "distribution": "0",
            "published": False,
            "Tag": [{"name": misp_tag(result.tlp)}],
            "Attribute": attributes,
            "Orgc": {"name": f"Ravn {__version__}"},
        }
    }


def has_tlp_tags(event: Mapping[str, Any]) -> bool:
    """Whether the event or any of its attributes has a `tlp:*` tag."""
    event = event.get("Event", event)
    if tlp_from_misp_tags(_tag_names(event.get("Tag"))):
        return True
    attributes: list[Any] = list(event.get("Attribute") or [])
    for obj in event.get("Object") or []:
        if isinstance(obj, Mapping):
            attributes.extend(obj.get("Attribute") or [])
    return any(
        isinstance(a, Mapping) and tlp_from_misp_tags(_tag_names(a.get("Tag"))) for a in attributes
    )
