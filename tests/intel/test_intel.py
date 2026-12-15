"""TLP model (FR-TLP-01/02/06), STIX (FR-INT-01/02), MISP (FR-INT-05..07), store (FR-INT-10)."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

import httpx
import pytest
import respx
import stix2

from ravn.core.models import (
    Fact,
    Finding,
    IoC,
    IoCType,
    LookupResult,
    Request,
    Verdict,
)
from ravn.intel import misp, stix
from ravn.intel.store import IntelStore, StoredIndicator, StoredObject
from ravn.intel.tlp import (
    TLP,
    misp_tag,
    stix_marking_id,
    tlp_from_misp_tags,
    tlp_from_stix_marking,
    tlp_from_stix_marking_ref,
)

# --- TLP --------------------------------------------------------------------------------


def test_tlp_order_and_parsing() -> None:
    assert TLP.CLEAR < TLP.GREEN < TLP.AMBER < TLP.AMBER_STRICT < TLP.RED
    assert max([TLP.GREEN, TLP.RED, TLP.AMBER]) is TLP.RED
    assert TLP.parse("TLP:WHITE") is TLP.CLEAR
    assert TLP.parse(" tlp:amber+strict ") is TLP.AMBER_STRICT
    assert TLP.parse("amber_strict") is TLP.AMBER_STRICT
    assert TLP.AMBER_STRICT.label == "TLP:AMBER+STRICT"
    assert TLP.most_restrictive([], TLP.GREEN) is TLP.GREEN
    with pytest.raises(ValueError):
        TLP.parse("purple")


def test_misp_tags() -> None:
    assert tlp_from_misp_tags(["osint", "tlp:green", "TLP:AMBER", "tlp:ex:chr"]) is TLP.AMBER
    assert tlp_from_misp_tags(["tlp:white"]) is TLP.CLEAR
    assert tlp_from_misp_tags(["osint"]) is None
    assert misp_tag(TLP.AMBER_STRICT) == "tlp:amber+strict"


def test_stix_markings() -> None:
    assert tlp_from_stix_marking_ref(stix2.TLP_AMBER.id) is TLP.AMBER
    assert tlp_from_stix_marking_ref(stix2.TLP_WHITE.id) is TLP.CLEAR
    assert tlp_from_stix_marking_ref(stix_marking_id(TLP.AMBER_STRICT)) is TLP.AMBER_STRICT
    custom = {"id": "marking-definition--x", "definition_type": "tlp", "definition": {"tlp": "red"}}
    assert tlp_from_stix_marking(custom) is TLP.RED
    assert tlp_from_stix_marking({"id": "marking-definition--y", "name": "TLP:GREEN"}) is TLP.GREEN
    assert tlp_from_stix_marking({"id": "marking-definition--z", "name": "Copyright"}) is None


# --- STIX import ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        ("[ipv4-addr:value = '203.0.113.10']", [(IoCType.IPV4, "203.0.113.10")]),
        ("[domain-name:value = 'Evil.Example']", [(IoCType.DOMAIN, "evil.example")]),
        ("[file:hashes.'SHA-256' = '" + "A" * 64 + "']", [(IoCType.SHA256, "a" * 64)]),
        (
            "[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']",
            [(IoCType.MD5, "d41d8cd98f00b204e9800998ecf8427e")],
        ),
        (
            "[url:value = 'http://evil.example/a'] OR [ipv4-addr:value = '198.51.100.1']",
            [(IoCType.URL, "http://evil.example/a"), (IoCType.IPV4, "198.51.100.1")],
        ),
        ("[url:value = 'http://evil.example/AND/x']", [(IoCType.URL, "http://evil.example/AND/x")]),
        ("[ipv4-addr:value = '203.0.113.0/24']", None),
        ("[ipv4-addr:value = '1.2.3.4'] AND [domain-name:value = 'a.example']", None),
        ("[ipv4-addr:value != '1.2.3.4']", None),
        ("[process:name = 'evil.exe']", None),
        ("[ipv4-addr:value = '1.2.3.4'] WITHIN 300 SECONDS", None),
    ],
)
def test_parse_pattern(pattern: str, expected: list[tuple[IoCType, str]] | None) -> None:
    assert stix.parse_pattern(pattern) == expected


def _bundle() -> dict[str, object]:
    amber2 = stix_marking_id(TLP.AMBER)
    return {
        "type": "bundle",
        "id": "bundle--1",
        "objects": [
            {
                "type": "indicator",
                "id": "indicator--1",
                "pattern_type": "stix",
                "name": "C2",
                "pattern": "[ipv4-addr:value = '203.0.113.10']",
                "object_marking_refs": [amber2],
            },
            {
                "type": "indicator",
                "id": "indicator--2",
                "pattern_type": "stix",
                "indicator_types": ["benign"],
                "pattern": "[domain-name:value = 'good.example']",
                "object_marking_refs": [stix2.TLP_GREEN.id, stix2.TLP_RED.id],
            },
            {"type": "indicator", "id": "indicator--3", "pattern_type": "sigma", "pattern": "x"},
            {
                "type": "indicator",
                "id": "indicator--4",
                "revoked": True,
                "pattern": "[ipv4-addr:value = '198.51.100.9']",
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--1",
                "name": "Command and Scripting",
                "external_references": [{"source_name": "mitre-attack", "external_id": "T1059"}],
            },
            {"type": "relationship", "id": "relationship--1"},
        ],
    }


def test_parse_bundle() -> None:
    parsed = stix.parse_bundle(_bundle(), feed="f", default_tlp=TLP.GREEN, max_objects=100)
    indicators = {(i.value, i.tlp, i.verdict) for i in parsed.indicators}
    assert indicators == {
        ("203.0.113.10", TLP.AMBER, Verdict.MALICIOUS),
        ("good.example", TLP.RED, Verdict.HARMLESS),
    }  # most restrictive wins
    assert parsed.unmatched_patterns == 1
    assert [(o.type, o.external_id, o.tlp) for o in parsed.objects] == [
        ("attack-pattern", "T1059", TLP.GREEN)
    ]


def test_parse_bundle_limits() -> None:
    with pytest.raises(stix.StixError):
        stix.parse_bundle(_bundle(), feed="f", default_tlp=TLP.GREEN, max_objects=2)
    with pytest.raises(stix.StixError):
        stix.parse_bundle({"type": "not-a-bundle"}, feed="f", default_tlp=TLP.GREEN, max_objects=2)
    assert stix.has_tlp_markings(_bundle())
    assert not stix.has_tlp_markings({"type": "bundle", "objects": [{"type": "indicator"}]})


# --- STIX / MISP export -----------------------------------------------------------------


def _result(ioc: IoC, verdict: Verdict = Verdict.MALICIOUS) -> LookupResult:
    finding = Finding(
        provider="p",
        provider_name="Provider",
        ioc=ioc,
        status="ok",
        verdict=verdict,
        facts=[Fact(label="Score", value="100 %")],
        tlp=TLP.GREEN,
        fetched_at="2026-10-31T12:00:00Z",
    )  # type: ignore[arg-type]
    request = Request(lookup="ip")
    return LookupResult(
        id="0190",
        lookup="ip",
        ioc=ioc,
        request=request,
        findings=[finding],
        verdict=verdict,
        tlp=TLP.GREEN,
        started_at=finding.fetched_at,
        finished_at=finding.fetched_at,
    )


@pytest.mark.parametrize(
    "ioc",
    [
        IoC(type=IoCType.IPV4, value="203.0.113.10", original="x"),
        IoC(type=IoCType.URL, value="http://evil.example/it's", original="x"),
        IoC(type=IoCType.SHA256, value="a" * 64, original="x"),
        IoC(type=IoCType.CVE, value="CVE-2021-44228", original="x"),
        IoC(type=IoCType.ASN, value="AS64500", original="x"),
    ],
)
@pytest.mark.parametrize("tlp_version", [1, 2])
def test_stix_export_is_valid(ioc: IoC, tlp_version: int) -> None:
    """FR-INT-02 / FR-TLP-06: the bundle parses with the OASIS library and carries TLP."""
    bundle = stix.export_bundle(_result(ioc), tlp_version=tlp_version)
    parsed = stix2.parse(json.dumps(bundle), allow_custom=True)
    assert parsed.type == "bundle"
    markings = [o for o in bundle["objects"] if o["type"] == "marking-definition"]
    assert {tlp_from_stix_marking(m) for m in markings} == {TLP.GREEN}
    assert all(
        o.get("object_marking_refs")
        for o in bundle["objects"]
        if o["type"] in ("indicator", "note")
    )


def test_stix_export_has_indicator_only_for_bad_verdicts() -> None:
    ioc = IoC(type=IoCType.DOMAIN, value="evil.example", original="x")
    malicious = stix.export_bundle(_result(ioc))
    harmless = stix.export_bundle(_result(ioc, Verdict.HARMLESS))
    assert any(o["type"] == "indicator" for o in malicious["objects"])
    assert not any(o["type"] == "indicator" for o in harmless["objects"])
    reparsed = stix.parse_bundle(malicious, feed="f", default_tlp=TLP.RED, max_objects=100)
    assert [(i.value, i.tlp) for i in reparsed.indicators] == [("evil.example", TLP.GREEN)]


def test_misp_export_event() -> None:
    event = misp.export_event(_result(IoC(type=IoCType.IPV4, value="203.0.113.10", original="x")))
    attributes = event["Event"]["Attribute"]
    assert attributes[0]["type"] == "ip-dst" and attributes[0]["to_ids"] is True
    assert {"name": "tlp:green"} in event["Event"]["Tag"]
    round_trip = misp.event_indicators(event, feed="f", default_tlp=TLP.RED)
    assert [(i.value, i.tlp) for i in round_trip] == [("203.0.113.10", TLP.GREEN)]


# --- MISP import ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("misp_type", "value", "expected"),
    [
        ("ip-dst", "203.0.113.10", [(IoCType.IPV4, "203.0.113.10")]),
        ("ip-src|port", "2001:db8::1|443", [(IoCType.IPV6, "2001:db8::1")]),
        (
            "domain|ip",
            "evil.example|198.51.100.1",
            [(IoCType.DOMAIN, "evil.example"), (IoCType.IPV4, "198.51.100.1")],
        ),
        ("filename|sha256", "a.exe|" + "B" * 64, [(IoCType.SHA256, "b" * 64)]),
        ("vulnerability", "cve-2021-44228", [(IoCType.CVE, "CVE-2021-44228")]),
        ("ip-dst", "not-an-ip", []),
        ("comment", "hello", []),
    ],
)
def test_attribute_iocs(misp_type: str, value: str, expected: list[tuple[IoCType, str]]) -> None:
    assert misp.attribute_iocs(misp_type, value) == expected


def test_event_tlp_precedence() -> None:
    event = {
        "Event": {
            "info": "x",
            "uuid": "e1",
            "Tag": [{"name": "tlp:green"}],
            "Attribute": [
                {"type": "domain", "value": "a.example", "to_ids": True},
                {"type": "domain", "value": "b.example", "Tag": [{"name": "tlp:red"}]},
            ],
            "Object": [
                {"Attribute": [{"type": "md5", "value": "d41d8cd98f00b204e9800998ecf8427e"}]}
            ],
        }
    }
    found = {
        (i.value, i.tlp, i.verdict)
        for i in misp.event_indicators(event, feed="f", default_tlp=TLP.AMBER)
    }
    assert found == {
        ("a.example", TLP.GREEN, Verdict.MALICIOUS),
        ("b.example", TLP.RED, Verdict.SUSPICIOUS),
        ("d41d8cd98f00b204e9800998ecf8427e", TLP.GREEN, Verdict.SUSPICIOUS),
    }
    assert misp.has_tlp_tags(event)
    assert not misp.has_tlp_tags({"Event": {"Attribute": [{"type": "domain"}]}})


@respx.mock
async def test_misp_feed_sync_is_incremental() -> None:
    base = "https://feed.example/misp/"
    respx.get(f"{base}manifest.json").mock(
        return_value=httpx.Response(
            200,
            json={
                "11111111-1111-4111-8111-111111111111": {"timestamp": "100"},
                "22222222-2222-4222-8222-222222222222": {"timestamp": "200"},
                "../../etc/passwd": {"timestamp": "300"},
            },
        )
    )
    respx.get(f"{base}22222222-2222-4222-8222-222222222222.json").mock(
        return_value=httpx.Response(
            200,
            json={
                "Event": {"info": "new", "Attribute": [{"type": "domain", "value": "evil.example"}]}
            },
        )
    )
    async with httpx.AsyncClient() as client:
        indicators, cursor = await misp.sync_misp_feed(
            client, base, feed="f", default_tlp=TLP.CLEAR, since=150
        )
    assert [i.value for i in indicators] == ["evil.example"]
    assert cursor == 300  # the unsafe key is never fetched, but the cursor moves past it


# --- store ------------------------------------------------------------------------------


async def test_store_lookup_expiry_and_objects(store: IntelStore) -> None:
    ioc = IoC(type=IoCType.DOMAIN, value="evil.example", original="x")
    await store.upsert_indicators(
        [
            StoredIndicator(
                feed="a",
                ioc_type=IoCType.DOMAIN,
                value="evil.example",
                tlp=TLP.GREEN,
                verdict=Verdict.MALICIOUS,
                label="from a",
            ),
            StoredIndicator(
                feed="b",
                ioc_type=IoCType.DOMAIN,
                value="evil.example",
                tlp=TLP.AMBER,
                verdict=Verdict.SUSPICIOUS,
                label="from b",
            ),
        ]
    )
    assert [m.feed for m in await store.lookup(ioc)] == ["a", "b"]
    await store.expire("a", timedelta(seconds=-1))
    assert [m.feed for m in await store.lookup(ioc)] == ["b"]
    assert await store.count_indicators("b") == 1

    await store.replace_objects(
        "attack",
        [
            StoredObject(
                feed="attack",
                id="attack-pattern--1",
                type="attack-pattern",
                external_id="T1059",
                name="Command and Scripting Interpreter",
                tlp=TLP.CLEAR,
                payload={"name": "x"},
            ),
        ],
    )
    assert (await store.find_objects("t1059"))[0].external_id == "T1059"
    assert (await store.find_objects("scripting"))[0].id == "attack-pattern--1"
    assert await store.find_objects("100%_") == []
    await store.set_feed_state("attack", cursor="c1", object_count=1, error=None)
    await store.set_feed_state("attack", cursor=None, object_count=1, error="boom")
    state = await store.feed_state("attack")
    assert state is not None and state.cursor == "c1" and state.last_error == "boom"


# --- edge cases: label parsing, pattern corners, bundle limits, MISP details ------------


@pytest.mark.parametrize(
    "label",
    ["", "tlp:", "tlp", "amber strict", "AMBER STRICT", "tlp:amber+strict+", "🟥", "greenish"],
)
def test_tlp_parse_rejects_unknown_labels(label: str) -> None:
    """FR-TLP-01: only the five 2.0 labels and the 1.0 aliases parse; anything else fails."""
    with pytest.raises(ValueError, match="unknown TLP label"):
        TLP.parse(label)


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        ("CLEAR", TLP.CLEAR),
        ("tlp:clear", TLP.CLEAR),
        ("White", TLP.CLEAR),  # TLP 1.0 WHITE reads as CLEAR (FR-TLP-01)
        ("TLP:WHITE", TLP.CLEAR),
        ("green", TLP.GREEN),
        ("tlp:amber", TLP.AMBER),
        ("AMBER+STRICT", TLP.AMBER_STRICT),
        ("amber-strict", TLP.AMBER_STRICT),
        ("red", TLP.RED),
    ],
)
def test_tlp_parse_accepts_every_alias(label: str, expected: TLP) -> None:
    assert TLP.parse(label) is expected
    assert expected.label == f"TLP:{expected.value.upper()}"


def test_most_restrictive_marking_wins_over_all_labels() -> None:
    """FR-TLP-02: with several markings, the most restrictive one applies."""
    assert TLP.most_restrictive([TLP.CLEAR, TLP.RED, TLP.GREEN], TLP.CLEAR) is TLP.RED
    assert TLP.most_restrictive([TLP.AMBER], TLP.RED) is TLP.AMBER
    assert TLP.most_restrictive([], TLP.AMBER_STRICT) is TLP.AMBER_STRICT


def test_stix_tlp2_marking_ids_round_trip() -> None:
    """FR-TLP-06: every TLP 2.0 marking-definition id maps back to its label."""
    for tlp in TLP:
        marking = stix.stix_tlp2_marking(tlp)
        assert tlp_from_stix_marking(marking) is tlp
        assert tlp_from_stix_marking_ref(marking["id"]) is tlp
        assert stix_marking_id(tlp, version=2) == marking["id"]
    # TLP 1.0 ids (from the stix2 library) map WHITE -> CLEAR.
    assert tlp_from_stix_marking_ref(stix2.TLP_WHITE.id) is TLP.CLEAR
    unknown = "marking-definition--00000000-0000-0000-0000-000000000000"
    assert tlp_from_stix_marking_ref(unknown) is None


@pytest.mark.parametrize(
    ("pattern", "expected"),
    [
        ("", None),  # no comparison at all
        ("[email-addr:value = 'User@Example.COM']", [(IoCType.EMAIL, "user@example.com")]),
        ("[ipv6-addr:value = '2001:4860:4860::8888']", [(IoCType.IPV6, "2001:4860:4860::8888")]),
        (
            "[file:hashes.'SHA-512' = '" + "c" * 128 + "']",
            [(IoCType.SHA512, "c" * 128)],
        ),
        ("[file:hashes.'SHA-256' = 'not-a-hash']", None),  # unnormalisable value
        ("[file:hashes.'SHA-256' = '" + "a" * 64 + "'] AND [file:name = 'x']", None),
        (
            "[url:value = 'http://evil.example/?a=1&b=2'] OR [url:value = 'ftp://e.example/f']",
            [(IoCType.URL, "http://evil.example/?a=1&b=2"), (IoCType.URL, "ftp://e.example/f")],
        ),
        ("[domain-name:value = 'evil.example' IN ('a', 'b')]", None),  # IN is complex
    ],
)
def test_parse_pattern_corners(pattern: str, expected: list[tuple[IoCType, str]] | None) -> None:
    """FR-INT-01: simple equality patterns match; operators, CIDRs and junk do not."""
    assert stix.parse_pattern(pattern) == expected


def test_parse_objects_limits_are_inclusive() -> None:
    """FR-INT-08: exactly max_objects is fine; one more is rejected."""
    objects = [
        {
            "type": "indicator",
            "id": f"indicator--{i}",
            "pattern": "[domain-name:value = 'a.example']",
        }
        for i in range(3)
    ]
    parsed = stix.parse_objects(objects, feed="f", default_tlp=TLP.GREEN, max_objects=3)
    assert len(parsed.indicators) == 3
    with pytest.raises(stix.StixError, match="limit"):
        stix.parse_objects([*objects, objects[0]], feed="f", default_tlp=TLP.GREEN, max_objects=3)


@pytest.mark.parametrize(
    "objects",
    [
        [{"id": "no-type"}],  # every object needs a type
        ["just-a-string"],
    ],
)
def test_parse_objects_rejects_objects_without_a_type(objects: list[Any]) -> None:
    with pytest.raises(stix.StixError, match="type"):
        stix.parse_objects(objects, feed="f", default_tlp=TLP.GREEN, max_objects=10)


def test_deprecated_and_revoked_objects_are_skipped() -> None:
    objects = [
        {
            "type": "indicator",
            "id": "indicator--x",
            "pattern": "[domain-name:value = 'a.example']",
            "x_mitre_deprecated": True,
        },
        {
            "type": "indicator",
            "id": "indicator--y",
            "pattern": "[domain-name:value = 'b.example']",
            "revoked": True,
        },
    ]
    parsed = stix.parse_objects(objects, feed="f", default_tlp=TLP.GREEN, max_objects=10)
    assert parsed.indicators == [] and parsed.objects == []


def test_misp_export_uses_the_result_tlp_tag_and_defaults_for_untagged_events() -> None:
    """FR-TLP-06 / FR-INT-05: MISP exports carry tlp:* tags; untagged imports take the default."""
    result = _result(IoC(type=IoCType.DOMAIN, value="evil.example", original="x"))
    event = misp.export_event(result)
    assert {"name": "tlp:green"} in event["Event"]["Tag"]
    untagged = {"Event": {"info": "x", "Attribute": [{"type": "domain", "value": "a.example"}]}}
    indicators = misp.event_indicators(untagged, feed="f", default_tlp=TLP.AMBER)
    assert [(i.value, i.tlp) for i in indicators] == [("a.example", TLP.AMBER)]
    assert misp.tlp_from_misp_tags(["tlp:amber+strict"]) is TLP.AMBER_STRICT
    assert misp.misp_tag(TLP.RED) == "tlp:red"
