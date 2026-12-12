"""FR-IOC-01..05: detection, refanging, validation, defanging and extraction."""

from __future__ import annotations

import pytest

from ravn.core.ioc import (
    IoCError,
    defang,
    defang_text,
    detect,
    extract_iocs,
    normalise,
    parse_ioc,
    parse_ip_targets,
    refang,
)
from ravn.core.models import IoC, IoCType

GENESIS_BTC = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
BECH32_BTC = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("8.8.8.8", IoCType.IPV4),
        ("2001:4860:4860::8888", IoCType.IPV6),
        ("[2001:4860:4860::8888]", IoCType.IPV6),
        ("example.com", IoCType.DOMAIN),
        ("xn--bcher-kva.example", IoCType.DOMAIN),
        ("https://example.com/path?q=1", IoCType.URL),
        ("d41d8cd98f00b204e9800998ecf8427e", IoCType.MD5),
        ("da39a3ee5e6b4b0d3255bfef95601890afd80709", IoCType.SHA1),
        ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", IoCType.SHA256),
        ("a" * 128, IoCType.SHA512),
        ("user@example.com", IoCType.EMAIL),
        ("CVE-2021-44228", IoCType.CVE),
        ("cve-2024-12345", IoCType.CVE),
        ("AS15169", IoCType.ASN),
        ("T1059.001", IoCType.ATTACK),
        ("G0016", IoCType.ATTACK),
        ("+31612345678", IoCType.PHONE),
        ("0031612345678", IoCType.PHONE),
        ("+31 6 1234 5678", IoCType.PHONE),
        ("+31", None),
        ("+3161234567890123456", None),
        (GENESIS_BTC, IoCType.BTC),
        (BECH32_BTC, IoCType.BTC),
        ("KB5034441", IoCType.KB),
        ("kb5034441", IoCType.KB),
        ("hello", None),
        ("invoice", None),
    ],
)
def test_detect(value: str, expected: IoCType | None) -> None:
    assert detect(value) is expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("+31612345678", "+31612345678"),
        ("+31 6 1234 5678", "+31612345678"),
        ("+31 (6) 1234-5678", "+31612345678"),
        ("0031612345678", "+31612345678"),
        ("+31", None),
        ("31612345678", None),  # no international prefix: ambiguous
    ],
)
def test_phone_normalisation(raw: str, expected: str | None) -> None:
    assert normalise(IoCType.PHONE, raw) == expected


def test_phone_parses_only_in_e164_form() -> None:
    assert parse_ioc("+31 6 1234 5678", {IoCType.PHONE}).value == "+31612345678"
    with pytest.raises(IoCError):
        parse_ioc("31612345678", {IoCType.PHONE})


def test_phone_extraction_needs_one_contiguous_token() -> None:
    iocs, _ = extract_iocs("call +31612345678 today", 10)
    assert [i.value for i in iocs] == ["+31612345678"]


def test_btc_checksum_is_verified() -> None:
    assert detect(GENESIS_BTC[:-1] + "b") is not IoCType.BTC
    assert detect(BECH32_BTC[:-1] + "x") is not IoCType.BTC


@pytest.mark.parametrize(
    ("defanged", "refanged"),
    [
        ("hxxp://example[.]com/a", "http://example.com/a"),
        ("hXXps[://]evil(.)example", "https://evil.example"),
        ("example[dot]com", "example.com"),
        ("8.8.8[.]8", "8.8.8.8"),
        ("user[@]example[.]com", "user@example.com"),
        ("fxp://example.com", "ftp://example.com"),
        ("example\\.com", "example.com"),
    ],
)
def test_refang(defanged: str, refanged: str) -> None:
    assert refang(defanged) == refanged


def test_parse_ioc_refangs_and_normalises() -> None:
    ioc = parse_ioc("  HXXPS://Example[.]COM/Path  ")
    assert ioc.type is IoCType.URL
    assert ioc.value == "https://example.com/Path"
    assert ioc.original == "  HXXPS://Example[.]COM/Path  "


def test_parse_ioc_drops_url_credentials() -> None:
    assert parse_ioc("https://user:secret@example.com/").value == "https://example.com/"


@pytest.mark.parametrize(
    "value",
    [
        "10.0.0.1",
        "192.168.1.1",
        "127.0.0.1",
        "169.254.1.1",
        "224.0.0.1",
        "0.0.0.0",
        "192.0.2.10",
        "100.64.0.1",
        "::1",
        "fe80::1",
        "fd00::1",
        "http://10.0.0.1/admin",
        "intranet.local",
        "printer.lan",
        "db.internal",
        "router.home.arpa",
        "user@corp.local",
    ],
)
def test_private_and_internal_values_are_rejected(value: str) -> None:
    """FR-IOC-03: never look up private addresses or internal names (OPSEC)."""
    with pytest.raises(IoCError):
        parse_ioc(value)


def test_parse_ioc_rejects_wrong_type_for_task() -> None:
    with pytest.raises(IoCError) as info:
        parse_ioc("example.com", accepts=[IoCType.IPV4])
    assert info.value.params == {"kind": "domain"}


def test_text_tasks_accept_free_text() -> None:
    assert parse_ioc("Cobalt Strike", accepts=[IoCType.ATTACK, IoCType.TEXT]).type is IoCType.TEXT
    assert parse_ioc("T1059", accepts=[IoCType.ATTACK, IoCType.TEXT]).type is IoCType.ATTACK


@pytest.mark.parametrize("value", ["", "   ", "x" * 3000, "not an indicator"])
def test_unusable_input(value: str) -> None:
    with pytest.raises(IoCError):
        parse_ioc(value)


@pytest.mark.parametrize(
    ("ioc_type", "value", "expected"),
    [
        (IoCType.IPV4, "8.8.8.8", "8.8.8[.]8"),
        (IoCType.DOMAIN, "evil.example.com", "evil[.]example[.]com"),
        (IoCType.URL, "https://evil.example/a.b", "hxxps[://]evil[.]example/a.b"),
        (IoCType.EMAIL, "a@evil.example", "a[@]evil[.]example"),
        (IoCType.IPV6, "2001:db8::1", "2001:db8:[:]1"),
        (
            IoCType.SHA1,
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        ),
    ],
)
def test_defang(ioc_type: IoCType, value: str, expected: str) -> None:
    """FR-IOC-04: no clickable indicators in chat."""
    assert defang(IoC(type=ioc_type, value=value, original=value)) == expected


def test_defang_text_breaks_urls_in_free_text() -> None:
    text = defang_text("see https://evil.example/x and http://a.b")
    assert "https://" not in text and "http://" not in text
    assert "hxxps[://]evil[.]example/x" in text


def test_extract_finds_distinct_iocs_and_caps() -> None:
    text = (
        "C2 at 8.8.8[.]8 and hxxp://evil[.]example/payload, hash "
        "d41d8cd98f00b204e9800998ecf8427e, again 8.8.8.8, see CVE-2021-44228. "
        "Internal 10.0.0.5 is ignored."
    )
    iocs, skipped = extract_iocs(text, limit=10)
    assert [(i.type, i.value) for i in iocs] == [
        (IoCType.IPV4, "8.8.8.8"),
        (IoCType.URL, "http://evil.example/payload"),
        (IoCType.MD5, "d41d8cd98f00b204e9800998ecf8427e"),
        (IoCType.CVE, "CVE-2021-44228"),
    ]
    assert skipped == 0
    capped, skipped = extract_iocs(text, limit=2)
    assert len(capped) == 2 and skipped == 2


def test_extract_ignores_file_names_unless_defanged() -> None:
    iocs, _ = extract_iocs("open invoice.pdf from evil[.]sh or run setup.exe", limit=10)
    assert [i.value for i in iocs] == ["evil.sh"]


@pytest.mark.parametrize(
    ("ioc_type", "raw", "expected"),
    [
        (IoCType.ASN, "64500", "AS64500"),
        (IoCType.ASN, "as64500", "AS64500"),
        (IoCType.MD5, "D41D8CD98F00B204E9800998ECF8427E", "d41d8cd98f00b204e9800998ecf8427e"),
        (IoCType.DOMAIN, "Bücher.Example.", "xn--bcher-kva.example"),
        (IoCType.IPV4, "2001:db8::1", None),
        (IoCType.SHA256, "abc", None),
    ],
)
def test_normalise(ioc_type: IoCType, raw: str, expected: str | None) -> None:
    assert normalise(ioc_type, raw) == expected


def test_kb_numbers_are_recognised_and_upper_cased() -> None:
    """`/v1/lookup/vulnerability` takes KB numbers as well as CVEs."""
    assert parse_ioc("kb5034441").value == "KB5034441"
    assert parse_ioc("KB5034441").type is IoCType.KB
    assert normalise(IoCType.KB, "KB5034441") == "KB5034441"
    assert normalise(IoCType.KB, "KB12") is None  # too short to be a real article


# --- ip targets: one address, a CIDR block, a range ----------------------------------------


def test_a_single_address_is_one_target() -> None:
    targets = parse_ip_targets("8.8.8[.]8", limit=16)
    assert [t.value for t in targets] == ["8.8.8.8"]


def test_a_cidr_block_expands_to_its_usable_hosts() -> None:
    assert [t.value for t in parse_ip_targets("8.8.8.0/30", limit=16)] == ["8.8.8.1", "8.8.8.2"]
    assert [t.value for t in parse_ip_targets("8.8.8.8/32", limit=16)] == ["8.8.8.8"]
    assert [t.value for t in parse_ip_targets("2606:4700::/127", limit=16)] == [
        "2606:4700::",
        "2606:4700::1",
    ]


def test_a_range_expands_inclusively() -> None:
    targets = parse_ip_targets("8.8.8.1-8.8.8.3", limit=16)
    assert [t.value for t in targets] == ["8.8.8.1", "8.8.8.2", "8.8.8.3"]
    assert [t.value for t in parse_ip_targets("2606:4700::1-2606:4700::3", limit=16)] == [
        "2606:4700::1",
        "2606:4700::2",
        "2606:4700::3",
    ]


@pytest.mark.parametrize(
    "value",
    [
        "8.8.8.0/24",  # more than the limit
        "2606:4700::/64",  # vast, and must not be materialised
        "8.8.8.9-8.8.8.1",  # backwards
        "8.8.8.1-2606:4700::1",  # mixed families
        "8.8.8.1-9",  # shorthand is not accepted
        "10.0.0.0/30",  # private, so refused like a single private address
        "8.8.8.0/33",  # not a prefix length
    ],
)
def test_oversized_or_invalid_targets_are_refused(value: str) -> None:
    with pytest.raises(IoCError):
        parse_ip_targets(value, limit=16)
