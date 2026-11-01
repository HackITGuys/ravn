"""Traffic Light Protocol (TLP 2.0) model and mappings. See docs/architecture.md §9.

Every Finding and every stored indicator carries a TLP. Enforcement happens only in
`ravn.core.engine.apply_tlp` (FR-TLP-07); this module only models and maps labels.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from enum import StrEnum
from typing import Annotated, Any

import stix2
from pydantic import BeforeValidator


class TLP(StrEnum):
    """TLP 2.0 labels, ordered CLEAR < GREEN < AMBER < AMBER+STRICT < RED."""

    CLEAR = "clear"
    GREEN = "green"
    AMBER = "amber"
    AMBER_STRICT = "amber+strict"
    RED = "red"

    @property
    def rank(self) -> int:
        return _RANK[self]

    @property
    def label(self) -> str:
        """The canonical label, e.g. ``TLP:AMBER+STRICT``."""
        return f"TLP:{self.value.upper()}"

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, TLP):
            return NotImplemented
        return self.rank < other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, TLP):
            return NotImplemented
        return self.rank <= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, TLP):
            return NotImplemented
        return self.rank > other.rank

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, TLP):
            return NotImplemented
        return self.rank >= other.rank

    @classmethod
    def parse(cls, value: str) -> TLP:
        """Parse ``amber``, ``TLP:AMBER``, ``amber+strict``, ``white`` (TLP 1.0 → CLEAR), …"""
        key = value.strip().lower().replace(" ", "")
        key = key.removeprefix("tlp:")
        try:
            return _ALIASES[key]
        except KeyError:
            raise ValueError(f"unknown TLP label {value!r}") from None

    @classmethod
    def most_restrictive(cls, values: Iterable[TLP], default: TLP) -> TLP:
        found = list(values)
        return max(found) if found else default


_RANK = {TLP.CLEAR: 0, TLP.GREEN: 1, TLP.AMBER: 2, TLP.AMBER_STRICT: 3, TLP.RED: 4}
_ALIASES = {
    "clear": TLP.CLEAR,
    "white": TLP.CLEAR,
    "green": TLP.GREEN,
    "amber": TLP.AMBER,
    "amber+strict": TLP.AMBER_STRICT,
    "amber_strict": TLP.AMBER_STRICT,
    "amber-strict": TLP.AMBER_STRICT,
    "red": TLP.RED,
}


def _coerce(value: object) -> object:
    return TLP.parse(value) if isinstance(value, str) else value


TLPValue = Annotated[TLP, BeforeValidator(_coerce)]
"""A TLP field that also accepts ``TLP:AMBER``-style and TLP 1.0 labels."""

# --- STIX 2.1 ---------------------------------------------------------------------------
# TLP 1.0 marking definitions come from the stix2 library (STIX 2.1 specification §7.2.1.4).
_STIX_TLP1 = {
    stix2.TLP_WHITE.id: TLP.CLEAR,
    stix2.TLP_GREEN.id: TLP.GREEN,
    stix2.TLP_AMBER.id: TLP.AMBER,
    stix2.TLP_RED.id: TLP.RED,
}
_STIX_TLP1_OBJECTS = {
    TLP.CLEAR: stix2.TLP_WHITE,
    TLP.GREEN: stix2.TLP_GREEN,
    TLP.AMBER: stix2.TLP_AMBER,
    TLP.RED: stix2.TLP_RED,
}

# TLP 2.0 marking definitions as published by OASIS in
# https://github.com/oasis-open/cti-stix-common-objects/tree/main/extension-definition-specifications/tlp-2.0
# (examples/tlp-*.json). The stix2 library predates TLP 2.0, so the values live here, once.
TLP2_EXTENSION_ID = "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d"
TLP2_CREATED = "2022-10-01T00:00:00.000Z"
_STIX_TLP2_IDS = {
    TLP.CLEAR: "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487",
    TLP.GREEN: "marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb",
    TLP.AMBER: "marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421",
    TLP.AMBER_STRICT: "marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003",
    TLP.RED: "marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1",
}
_STIX_TLP2 = {marking_id: tlp for tlp, marking_id in _STIX_TLP2_IDS.items()}


def stix_marking_id(tlp: TLP, *, version: int = 2) -> str:
    """The marking-definition ID for a TLP label (TLP 2.0 by default)."""
    if version == 1:
        return str(stix_tlp1_marking(tlp)["id"])
    return _STIX_TLP2_IDS[tlp]


def stix_tlp2_marking(tlp: TLP) -> dict[str, Any]:
    """The full TLP 2.0 marking-definition object, to include in exported bundles."""
    return {
        "type": "marking-definition",
        "spec_version": "2.1",
        "id": _STIX_TLP2_IDS[tlp],
        "created": TLP2_CREATED,
        "name": tlp.label,
        "extensions": {
            TLP2_EXTENSION_ID: {"extension_type": "property-extension", "tlp_2_0": tlp.value}
        },
    }


def stix_tlp1_marking(tlp: TLP) -> dict[str, Any]:
    """The TLP 1.0 marking-definition object. AMBER+STRICT has no 1.0 equivalent → RED."""
    obj = _STIX_TLP1_OBJECTS.get(tlp, stix2.TLP_RED)
    result: dict[str, Any] = json.loads(obj.serialize())
    return result


def tlp_from_stix_marking(marking: Mapping[str, Any]) -> TLP | None:
    """TLP of a marking-definition object, by known ID or by its content."""
    marking_id = marking.get("id")
    if isinstance(marking_id, str):
        known = tlp_from_stix_marking_ref(marking_id)
        if known is not None:
            return known
    extensions = marking.get("extensions")
    if isinstance(extensions, Mapping):
        tlp2 = extensions.get(TLP2_EXTENSION_ID)
        if isinstance(tlp2, Mapping) and isinstance(tlp2.get("tlp_2_0"), str):
            return _parse_or_none(tlp2["tlp_2_0"])
    definition = marking.get("definition")
    if marking.get("definition_type") == "tlp" and isinstance(definition, Mapping):
        value = definition.get("tlp")
        if isinstance(value, str):
            return _parse_or_none(value)
    name = marking.get("name")
    if isinstance(name, str) and name.upper().startswith("TLP:"):
        return _parse_or_none(name)
    return None


def tlp_from_stix_marking_ref(ref: str) -> TLP | None:
    return _STIX_TLP2.get(ref) or _STIX_TLP1.get(ref)


# --- MISP -------------------------------------------------------------------------------


def tlp_from_misp_tags(tags: Iterable[str]) -> TLP | None:
    """Most restrictive TLP among MISP tags such as ``tlp:amber``; None if there is none."""
    found = [tlp for tag in tags if (tlp := _parse_misp_tag(tag)) is not None]
    return max(found) if found else None


def misp_tag(tlp: TLP) -> str:
    return f"tlp:{tlp.value}"


def _parse_misp_tag(tag: str) -> TLP | None:
    tag = tag.strip().lower()
    if not tag.startswith("tlp:"):
        return None
    return _parse_or_none(tag)


def _parse_or_none(value: str) -> TLP | None:
    try:
        return TLP.parse(value)
    except ValueError:
        return None
