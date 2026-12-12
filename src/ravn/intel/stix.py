"""STIX 2.1 import and export (ADR-0004, docs/architecture.md §10).

Import: simple equality patterns (`[ipv4-addr:value = '…']`, `[file:hashes.'SHA-256' = '…']`,
optionally OR-ed) become matchable indicators. Anything more complex is kept as an object
but not matched. Export: a task result becomes a bundle with TLP marking-definitions.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ravn import __version__
from ravn.core.ioc import normalise
from ravn.core.models import IoCType, LookupResult, Verdict
from ravn.intel.store import StoredIndicator, StoredObject
from ravn.intel.tlp import (
    TLP,
    stix_marking_id,
    stix_tlp1_marking,
    stix_tlp2_marking,
    tlp_from_stix_marking,
    tlp_from_stix_marking_ref,
)

# STIX 2.1 §2.9: namespace for deterministic SCO identifiers.
SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
RAVN_IDENTITY_ID = (
    f"identity--{uuid.uuid5(uuid.NAMESPACE_URL, 'https://github.com/HackITGuys/ravn')}"
)
RAVN_IDENTITY_CREATED = "2026-01-01T00:00:00.000Z"

_COMPARISON = re.compile(
    r"(?P<object>[a-z0-9-]+):(?P<path>[A-Za-z0-9_.'\-]+)\s*=\s*'(?P<value>(?:[^'\\]|\\.)*)'"
)
_COMPLEX = re.compile(
    r"\b(?:AND|FOLLOWEDBY|WITHIN|REPEATS|START|STOP|MATCHES|LIKE|ISSUBSET|"
    r"ISSUPERSET|IN|NOT)\b|!=|<|>"
)
_HASH_PATHS = {
    "md5": IoCType.MD5,
    "sha-1": IoCType.SHA1,
    "sha1": IoCType.SHA1,
    "sha-256": IoCType.SHA256,
    "sha256": IoCType.SHA256,
    "sha-512": IoCType.SHA512,
    "sha512": IoCType.SHA512,
}
_VALUE_OBJECTS = {
    "ipv4-addr": IoCType.IPV4,
    "ipv6-addr": IoCType.IPV6,
    "domain-name": IoCType.DOMAIN,
    "url": IoCType.URL,
    "email-addr": IoCType.EMAIL,
}

KNOWLEDGE_TYPES = frozenset(
    {
        "attack-pattern",
        "x-mitre-tactic",
        "intrusion-set",
        "malware",
        "tool",
        "course-of-action",
        "campaign",
        "x-mitre-data-source",
        "threat-actor",
        "vulnerability",
    }
)


class StixError(ValueError):
    pass


@dataclass
class ParsedIntel:
    indicators: list[StoredIndicator] = field(default_factory=list)
    objects: list[StoredObject] = field(default_factory=list)
    unmatched_patterns: int = 0


def parse_pattern(pattern: str) -> list[tuple[IoCType, str]] | None:
    """Matchable (type, value) pairs of a simple pattern; None when it is too complex."""
    skeleton = re.sub(r"'(?:[^'\\]|\\.)*'", "''", pattern)  # ignore operators inside values
    if _COMPLEX.search(skeleton):
        return None
    out: list[tuple[IoCType, str]] = []
    for match in _COMPARISON.finditer(pattern):
        obj, path = match["object"], match["path"]
        value = match["value"].replace("\\'", "'").replace("\\\\", "\\")
        ioc_type: IoCType | None = None
        if obj in _VALUE_OBJECTS and path == "value":
            ioc_type = _VALUE_OBJECTS[obj]
            if ioc_type is IoCType.IPV4 and "/" in value:
                ioc_type = None  # CIDR ranges are not matched
        elif obj == "file" and path.startswith("hashes."):
            ioc_type = _HASH_PATHS.get(path.removeprefix("hashes.").strip("'").lower())
        if ioc_type is None:
            return None
        normalised = normalise(ioc_type, value)
        if normalised is None:
            return None
        out.append((ioc_type, normalised))
    return out or None


def parse_bundle(
    bundle: Mapping[str, Any], *, feed: str, default_tlp: TLP, max_objects: int
) -> ParsedIntel:
    """Indicators and knowledge objects from a STIX 2.1 bundle (or a plain object list)."""
    objects = bundle.get("objects") if bundle.get("type") == "bundle" else None
    if not isinstance(objects, list):
        raise StixError("not a STIX 2.1 bundle")
    return parse_objects(objects, feed=feed, default_tlp=default_tlp, max_objects=max_objects)


def parse_objects(
    objects: list[Any], *, feed: str, default_tlp: TLP, max_objects: int
) -> ParsedIntel:
    if len(objects) > max_objects:
        raise StixError(f"{len(objects)} objects; the limit is {max_objects}")
    markings: dict[str, TLP] = {}
    for obj in objects:
        if isinstance(obj, Mapping) and obj.get("type") == "marking-definition":
            tlp = tlp_from_stix_marking(obj)
            if tlp is not None and isinstance(obj.get("id"), str):
                markings[obj["id"]] = tlp

    parsed = ParsedIntel()
    for obj in objects:
        if not isinstance(obj, Mapping) or not isinstance(obj.get("type"), str):
            raise StixError("every STIX object needs a type")
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        tlp = _object_tlp(obj, markings, default_tlp)
        if obj["type"] == "indicator":
            pairs = (
                parse_pattern(str(obj.get("pattern", "")))
                if obj.get("pattern_type", "stix") == "stix"
                else None
            )
            if pairs is None:
                parsed.unmatched_patterns += 1
            else:
                label = str(obj.get("name") or obj.get("description") or "")[:200]
                verdict = _indicator_verdict(obj.get("indicator_types"))
                valid_until = _timestamp(obj.get("valid_until"))
                for ioc_type, value in pairs:
                    parsed.indicators.append(
                        StoredIndicator(
                            feed=feed,
                            ioc_type=ioc_type,
                            value=value,
                            tlp=tlp,
                            verdict=verdict,
                            label=label,
                            source_ref=str(obj.get("id")),
                            valid_until=valid_until,
                        )
                    )
        elif obj["type"] in KNOWLEDGE_TYPES and isinstance(obj.get("id"), str):
            parsed.objects.append(
                StoredObject(
                    feed=feed,
                    id=obj["id"],
                    type=obj["type"],
                    external_id=_external_id(obj),
                    name=str(obj["name"]) if obj.get("name") else None,
                    tlp=tlp,
                    payload=dict(obj),
                )
            )
    return parsed


def _object_tlp(obj: Mapping[str, Any], markings: Mapping[str, TLP], default: TLP) -> TLP:
    refs = obj.get("object_marking_refs") or []
    found = [
        tlp
        for ref in refs
        if isinstance(ref, str)
        and (tlp := markings.get(ref) or tlp_from_stix_marking_ref(ref)) is not None
    ]
    return TLP.most_restrictive(found, default)  # several markings: most restrictive wins


def _indicator_verdict(types: object) -> Verdict:
    if isinstance(types, list) and "benign" in types:
        return Verdict.HARMLESS
    if isinstance(types, list) and ("anomalous-activity" in types or "unknown" in types):
        return Verdict.SUSPICIOUS
    return Verdict.MALICIOUS


def _external_id(obj: Mapping[str, Any]) -> str | None:
    for ref in obj.get("external_references") or []:
        if isinstance(ref, Mapping) and ref.get("source_name") in ("mitre-attack", "cve"):
            value = ref.get("external_id")
            return str(value) if value else None
    return None


def _timestamp(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


# --- export -----------------------------------------------------------------------------

_SCO_TYPES = {
    IoCType.IPV4: "ipv4-addr",
    IoCType.IPV6: "ipv6-addr",
    IoCType.DOMAIN: "domain-name",
    IoCType.URL: "url",
    IoCType.EMAIL: "email-addr",
}
_HASH_NAMES = {
    IoCType.MD5: "MD5",
    IoCType.SHA1: "SHA-1",
    IoCType.SHA256: "SHA-256",
    IoCType.SHA512: "SHA-512",
}


def _deterministic_id(stix_type: str, contributing: Mapping[str, Any]) -> str:
    canonical = json.dumps(contributing, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return f"{stix_type}--{uuid.uuid5(SCO_NAMESPACE, canonical)}"


def _pattern_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def export_bundle(result: LookupResult, *, tlp_version: int = 2) -> dict[str, Any]:
    """A STIX 2.1 bundle for a task result (FR-INT-02). Only visible findings are exported."""
    now = _stix_time(result.finished_at)
    ioc = result.ioc
    used_tlps = {f.tlp for f in result.findings} | {result.tlp}
    objects: list[dict[str, Any]] = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": RAVN_IDENTITY_ID,
            "created": RAVN_IDENTITY_CREATED,
            "modified": RAVN_IDENTITY_CREATED,
            "name": "Ravn (HackITGuys)",
            "identity_class": "system",
            "description": f"Ravn {__version__} threat-intelligence enrichment",
        }
    ]
    for tlp in sorted(used_tlps):
        objects.append(stix_tlp2_marking(tlp) if tlp_version == 2 else stix_tlp1_marking(tlp))

    def marking(tlp: TLP) -> list[str]:
        return [stix_marking_id(tlp, version=tlp_version)]

    subject, pattern = _subject(ioc.type, ioc.value, now, marking(result.tlp))
    refs: list[str] = []
    if subject is not None:
        objects.append(subject)
        refs.append(subject["id"])
    if pattern and result.verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
        indicator_id = f"indicator--{uuid.uuid4()}"
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator_id,
                "created": now,
                "modified": now,
                "created_by_ref": RAVN_IDENTITY_ID,
                "name": ioc.value,
                "indicator_types": [
                    "malicious-activity"
                    if result.verdict is Verdict.MALICIOUS
                    else "anomalous-activity"
                ],
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": now,
                "object_marking_refs": marking(result.tlp),
            }
        )
        refs.append(indicator_id)
    for finding in result.findings:
        if finding.status != "ok" or not refs:
            continue
        content = "\n".join(f"{f.label}: {f.value}" for f in finding.facts)
        objects.append(
            {
                "type": "note",
                "spec_version": "2.1",
                "id": f"note--{uuid.uuid4()}",
                "created": now,
                "modified": now,
                "created_by_ref": RAVN_IDENTITY_ID,
                "abstract": f"{finding.provider_name}: {finding.verdict.value}",
                "content": content or finding.verdict.value,
                "object_refs": refs,
                "object_marking_refs": marking(finding.tlp),
            }
        )
    return {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": objects}


def _subject(
    ioc_type: IoCType, value: str, now: str, markings: list[str]
) -> tuple[dict[str, Any] | None, str | None]:
    if ioc_type in _SCO_TYPES:
        stix_type = _SCO_TYPES[ioc_type]
        sco: dict[str, Any] = {
            "type": stix_type,
            "spec_version": "2.1",
            "id": _deterministic_id(stix_type, {"value": value}),
            "value": value,
            "object_marking_refs": markings,
        }
        return sco, f"[{stix_type}:value = '{_pattern_value(value)}']"
    if ioc_type in _HASH_NAMES:
        hashes = {_HASH_NAMES[ioc_type]: value}
        sco = {
            "type": "file",
            "spec_version": "2.1",
            "id": _deterministic_id("file", {"hashes": hashes}),
            "hashes": hashes,
            "object_marking_refs": markings,
        }
        return sco, f"[file:hashes.'{_HASH_NAMES[ioc_type]}' = '{value}']"
    if ioc_type is IoCType.CVE:
        return {
            "type": "vulnerability",
            "spec_version": "2.1",
            "id": f"vulnerability--{uuid.uuid5(SCO_NAMESPACE, value)}",
            "created": now,
            "modified": now,
            "name": value,
            "created_by_ref": RAVN_IDENTITY_ID,
            "external_references": [{"source_name": "cve", "external_id": value}],
            "object_marking_refs": markings,
        }, None
    if ioc_type is IoCType.ASN:
        number = int(value.removeprefix("AS"))
        return {
            "type": "autonomous-system",
            "spec_version": "2.1",
            "id": _deterministic_id("autonomous-system", {"number": number}),
            "number": number,
            "object_marking_refs": markings,
        }, None
    return None, None


def _stix_time(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"


def has_tlp_markings(bundle: Mapping[str, Any]) -> bool:
    """Whether any object in the bundle carries a recognisable TLP marking."""
    objects = [o for o in bundle.get("objects") or [] if isinstance(o, Mapping)]
    markings = {
        o.get("id")
        for o in objects
        if o.get("type") == "marking-definition" and tlp_from_stix_marking(o)
    }
    return any(
        isinstance(ref, str) and (ref in markings or tlp_from_stix_marking_ref(ref))
        for obj in objects
        for ref in obj.get("object_marking_refs") or []
    )
