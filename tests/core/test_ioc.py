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
        ("8.8.8.0/24", IoCType.CIDR),
        ("2606:4700::/32", IoCType.CIDR),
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


def test_free_text_is_not_an_indicator() -> None:
    with pytest.raises(IoCError):
        parse_ioc("Cobalt Strike", accepts=[IoCType.ATTACK])
    assert parse_ioc("T1059", accepts=[IoCType.ATTACK]).type is IoCType.ATTACK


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


def test_a_cidr_block_is_one_whole_range_target_by_default() -> None:
    """ADR-0030: a CIDR is queried as one whole range, with no size cap (8.0.0.0/8 included)."""
    targets = parse_ip_targets("8.8.8.0/30", limit=16)
    assert [(t.type.value, t.value) for t in targets] == [("cidr", "8.8.8.0/30")]
    assert [t.value for t in parse_ip_targets("8.8.8.8/32", limit=16)] == ["8.8.8.8/32"]
    assert [t.value for t in parse_ip_targets("2606:4700::/127", limit=16)] == ["2606:4700::/127"]
    huge = parse_ip_targets("8.0.0.0/8", limit=16)  # no cap in whole-range mode
    assert [(t.type.value, t.value) for t in huge] == [("cidr", "8.0.0.0/8")]


def test_a_cidr_block_explodes_to_its_usable_hosts_when_asked() -> None:
    assert [t.value for t in parse_ip_targets("8.8.8.0/30", limit=16, explode=True)] == [
        "8.8.8.1",
        "8.8.8.2",
    ]
    assert [t.value for t in parse_ip_targets("8.8.8.8/32", limit=16, explode=True)] == ["8.8.8.8"]
    assert [t.value for t in parse_ip_targets("2606:4700::/127", limit=16, explode=True)] == [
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
        "8.8.8.9-8.8.8.1",  # backwards
        "8.8.8.1-2606:4700::1",  # mixed families
        "8.8.8.1-9",  # shorthand is not accepted
        "10.0.0.0/30",  # private, so refused like a single private address
        "8.8.8.0/33",  # not a prefix length
        "8.8.8.8-",  # missing end
        "-8.8.8.8",  # missing start
        "",  # empty
    ],
)
def test_oversized_or_invalid_targets_are_refused(value: str) -> None:
    with pytest.raises(IoCError):
        parse_ip_targets(value, limit=16)


@pytest.mark.parametrize(
    "value",
    [
        "8.8.8.0/24",  # more than the limit when exploded
        "2606:4700::/64",  # vast, and must not be materialised when exploded
        "8.0.0.0/8",  # huge
    ],
)
def test_oversized_explosions_are_refused(value: str) -> None:
    """ADR-0030: the cap applies to exploded addresses only; whole-range mode has no cap."""
    with pytest.raises(IoCError):
        parse_ip_targets(value, limit=16, explode=True)


def test_cidr_detection_normalisation_and_public_guard() -> None:
    assert detect("8.8.8.0/24") is IoCType.CIDR
    assert parse_ioc("8.8.8.8/24").value == "8.8.8.0/24"  # host bits cleared
    assert normalise(IoCType.CIDR, "2606:4700:0:0::/32") == "2606:4700::/32"
    assert normalise(IoCType.CIDR, "8.8.8.0/33") is None  # not a prefix length
    assert detect("https://example.com/8.8.8.0/24") is IoCType.URL  # URLs are not CIDRs
    with pytest.raises(IoCError):  # private/reserved ranges are refused, whole or exploded
        parse_ip_targets("10.0.0.0/8", limit=16)
    with pytest.raises(IoCError):
        parse_ip_targets("192.168.0.0/16", limit=16)
    with pytest.raises(IoCError):
        parse_ip_targets("fe80::/10", limit=16)
    with pytest.raises(IoCError):
        parse_ip_targets("10.0.0.0/30", limit=16, explode=True)


# --- edge cases: lengths, refang variants, hash/IP/domain corners, target boundaries -----


def test_the_value_length_limit_is_2048_and_inclusive() -> None:
    """MAX_VALUE_LENGTH: 2048 characters are accepted, 2049 are refused as too long."""
    base = "http://example.com/"
    assert len(parse_ioc(base + "a" * (2048 - len(base))).value) == 2048
    with pytest.raises(IoCError, match="too long"):
        parse_ioc(base + "a" * (2049 - len(base)))


@pytest.mark.parametrize(
    ("defanged", "refanged"),
    [
        ("h**ps://example[.]com", "https://example.com"),
        ("example{dot}com", "example.com"),
        ("user(at)example{at}example[.]com".replace("(at)example{at}", "[@]"), "user@example.com"),
        ("fxp[://]example[.]com/f", "ftp://example.com/f"),
        ("HXXP[://]EXAMPLE[.]COM", "http://EXAMPLE.COM"),
        ("hxxp", "hxxp"),  # a bare scheme word without :// is left alone
    ],
)
def test_refang_more_variants(defanged: str, refanged: str) -> None:
    """FR-IOC-02: hxxp, [.], (.), {..}, [dot], [:], [@], fxp and escaped dots."""
    assert refang(defanged) == refanged


@pytest.mark.parametrize(
    "value",
    ["a" * 31, "a" * 33, "a" * 39, "a" * 41, "a" * 63, "a" * 65, "a" * 127, "a" * 129, "g" * 32],
)
def test_hashes_of_the_wrong_length_are_not_hashes(value: str) -> None:
    """FR-IOC-03: only 32/40/64/128 hex characters are hashes; anything else is not one."""
    assert detect(value) is None


def test_an_uppercase_hash_is_normalised_to_lowercase() -> None:
    ioc = parse_ioc("A" * 64)
    assert ioc.type is IoCType.SHA256 and ioc.value == "a" * 64


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2606:4700::1", IoCType.IPV6),
        ("2606:4700:0:0:0:0:0:1", IoCType.IPV6),  # long form
        ("2606:4700::0001", IoCType.IPV6),  # zero-padded
        ("1.2.3.4.5", None),  # too many octets, and not a domain
        ("256.1.1.1", None),
        ("c0ffee", None),  # hex but not a hash length, not an IP, no dot
        ("deadbeef" * 4, IoCType.MD5),  # 32 hex chars are an MD5, not a name
    ],
)
def test_detect_ip_and_ambiguous_edges(value: str, expected: IoCType | None) -> None:
    assert detect(value) is expected


def test_ipv6_normalisation_and_public_check() -> None:
    assert parse_ioc("2606:4700:0000::0001").value == "2606:4700::1"
    assert parse_ioc("[2606:4700::1]").value == "2606:4700::1"


@pytest.mark.parametrize(
    "value",
    [
        "2001:db8::1",  # documentation range
        "::ffff:10.0.0.1",  # v4-mapped private
        "ff02::1",  # multicast
        "::",  # unspecified
        "240.0.0.1",  # reserved (240.0.0.0/4)
        "255.255.255.255",  # broadcast
        "198.18.0.1",  # benchmarking range
    ],
)
def test_non_public_ips_are_rejected(value: str) -> None:
    """FR-IOC-03: reserved, multicast, mapped-private and documentation addresses stay out."""
    with pytest.raises(IoCError, match=r"Private, reserved|Private|reserved"):
        parse_ioc(value)


def test_idn_domains_become_punycode_and_broken_idns_are_rejected() -> None:
    assert parse_ioc("Bücher.Example").value == "xn--bcher-kva.example"
    with pytest.raises(IoCError):
        parse_ioc("exämple!.com")
    with pytest.raises(IoCError):
        parse_ioc("a" * 64 + ".example.com")  # one label longer than 63 characters
    with pytest.raises(IoCError):
        parse_ioc("example." + "a" * 250 + ".com")  # longer than 253 characters in total


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("http://example.com:8080/x", "http://example.com:8080/x"),
        ("HTTP://EXAMPLE.COM/Path", "http://example.com/Path"),
        ("http://[2606:4700::1]/x", "http://[2606:4700::1]/x"),
        ("ftp://example.com/f", "ftp://example.com/f"),
        ("http://example.com:99999/", None),  # port out of range
        ("http://example.com:abc/", None),  # port not a number
        ("javascript:alert(1)", None),  # not a fetchable scheme
        ("file:///etc/passwd", None),  # never a URL we would look up
        ("http://", None),  # no host
    ],
)
def test_url_edges(raw: str, expected: str | None) -> None:
    assert normalise(IoCType.URL, raw) == expected
    if expected is None:
        with pytest.raises(IoCError):
            parse_ioc(raw)


def test_email_domain_must_be_public() -> None:
    with pytest.raises(IoCError):
        parse_ioc("user@printer.lan")
    assert parse_ioc("User@Example.COM").value == "user@example.com"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("KB12345", "KB12345"),  # five digits: the shortest KB number
        ("KB123456789", None),  # nine digits: too long
        ("CVE-2021-442", None),  # three digits after the dash
        ("CVE-2021-44228", "CVE-2021-44228"),  # four or more digits are fine
        ("CVE-12345-123456", None),  # five-digit year
        ("AS0", "AS0"),
        ("AS4294967296", None),  # 2**32 and above are not real ASNs
        ("as15169", "AS15169"),
    ],
)
def test_identifier_boundaries(raw: str, expected: str | None) -> None:
    """FR-IOC-01/07: KB/CVE/ASN shapes have hard edges; outside them the input is unusable."""
    if expected is None:
        with pytest.raises(IoCError):
            parse_ioc(raw)
    else:
        assert parse_ioc(raw).value == expected


def test_cidr_and_range_limits_are_inclusive() -> None:
    """FR-IOC-06: exactly `limit` addresses are fine, one more is a refusal."""
    assert len(parse_ip_targets("8.8.8.0/29", limit=6, explode=True)) == 6  # 6 usable hosts
    with pytest.raises(IoCError) as info:
        parse_ip_targets("8.8.8.0/29", limit=5, explode=True)
    assert info.value.params == {"count": "6", "limit": "5"}
    assert len(parse_ip_targets("8.8.8.1-8.8.8.16", limit=16)) == 16
    with pytest.raises(IoCError) as info:
        parse_ip_targets("8.8.8.1-8.8.8.16", limit=15)
    assert info.value.params == {"count": "16", "limit": "15"}
    assert len(parse_ip_targets("8.8.8.0/31", limit=2, explode=True)) == 2  # point-to-point


def test_a_huge_cidr_is_refused_before_it_is_materialised_when_exploded() -> None:
    """FR-IOC-06: the count is checked first, so a /8 answers immediately with the count."""
    with pytest.raises(IoCError) as info:
        parse_ip_targets("8.0.0.0/8", limit=16, explode=True)
    assert info.value.params["count"] == str(2**24 - 2)  # hosts of a /8, never materialised


def test_extract_with_limit_zero_returns_everything_as_skipped() -> None:
    iocs, skipped = extract_iocs("8.8.8.8 1.1.1.1", limit=0)
    assert iocs == [] and skipped == 2
