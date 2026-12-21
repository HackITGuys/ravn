"""Indicator handling: detect, refang, normalise, validate, defang, extract (FR-IOC-01..05)."""

from __future__ import annotations

import hashlib
import ipaddress
import re
from collections.abc import Collection
from urllib.parse import urlsplit, urlunsplit

from ravn.core.models import HASH_TYPES, IP_LIKE_TYPES, IoC, IoCType

MAX_VALUE_LENGTH = 2048


class IoCError(ValueError):
    """Invalid or unacceptable input. `message` is for the caller."""

    def __init__(self, message: str, **params: str) -> None:
        super().__init__(message)
        self.message = message
        self.params = params


# --- refanging ----------------------------------------------------------------------------

_REFANG_RULES: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bh(?:xx|XX|\*\*|tt)p(s?)(?=(?:\[:\]|:)//|\[://\])", re.IGNORECASE), r"http\1"),
    (re.compile(r"\bfxp(?=(?:\[:\]|:)//|\[://\])", re.IGNORECASE), "ftp"),
    (re.compile(r"\[://\]"), "://"),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\\\."), "."),
    (re.compile(r"\[dot\]|\(dot\)|\{dot\}", re.IGNORECASE), "."),
    (re.compile(r"\[@\]|\[at\]|\(at\)|\{at\}", re.IGNORECASE), "@"),
]


def refang(text: str) -> str:
    """Undo common defanging: ``hxxp``, ``[.]``, ``(.)``, ``[dot]``, ``[:]``, ``[@]`` …"""
    for pattern, replacement in _REFANG_RULES:
        text = pattern.sub(replacement, text)
    return text


# --- detection and normalisation ---------------------------------------------------------

_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_KB = re.compile(r"^KB\d{5,8}$", re.IGNORECASE)
_ATTACK = re.compile(r"^(?:T\d{4}(?:\.\d{3})?|TA\d{4}|G\d{4}|S\d{4}|M\d{4}|C\d{4}|DS\d{4})$", re.I)
_ASN = re.compile(r"^AS(\d{1,10})$", re.IGNORECASE)
_PHONE_INPUT = re.compile(r"^(?:\+|00)[0-9][0-9\s().-]{6,19}$")
_PHONE_SEPARATORS = re.compile(r"[\s().-]")
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_HASH_LENGTHS = {32: IoCType.MD5, 40: IoCType.SHA1, 64: IoCType.SHA256, 128: IoCType.SHA512}
_URL = re.compile(r"^(?:https?|ftp)://", re.IGNORECASE)
_EMAIL = re.compile(r"^([A-Za-z0-9._%+\-]{1,64})@([^@\s]+)$")
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BTC_LEGACY = re.compile(r"^[13][1-9A-HJ-NP-Za-km-z]{25,34}$")
_BTC_BECH32 = re.compile(r"^bc1[02-9ac-hj-np-z]{11,71}$")
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

# Names that are internal or special-use: looking them up would leak internal names.
_SPECIAL_TLDS = frozenset(
    {
        "localhost",
        "local",
        "internal",
        "invalid",
        "test",
        "lan",
        "home",
        "corp",
        "intranet",
        "private",
        "arpa",
    }
)


def detect(value: str) -> IoCType | None:
    """Detect the indicator type of a refanged, stripped value."""
    if _CVE.match(value):
        return IoCType.CVE
    if _KB.match(value):
        return IoCType.KB
    if _ATTACK.match(value):
        return IoCType.ATTACK
    if _ASN.match(value):
        return IoCType.ASN
    if _PHONE_INPUT.match(value) and _normalise_phone(value) is not None:
        return IoCType.PHONE
    if _HEX.match(value) and len(value) in _HASH_LENGTHS:
        return _HASH_LENGTHS[len(value)]
    if "/" in value and _parse_cidr(value) is not None:
        return IoCType.CIDR
    ip = _parse_ip(value)
    if ip is not None:
        return IoCType.IPV4 if ip.version == 4 else IoCType.IPV6
    if _URL.match(value):
        return IoCType.URL
    if "@" in value and _EMAIL.match(value):
        return IoCType.EMAIL
    if _is_btc(value):
        return IoCType.BTC
    if normalise_domain(value) is not None:
        return IoCType.DOMAIN
    return None


def normalise(ioc_type: IoCType, value: str) -> str | None:
    """Canonical form of a value of a known type, or None if it is malformed.

    Does not apply the "public only" rules of `parse_ioc`; feeds use this as well.
    """
    value = value.strip()
    match ioc_type:
        case IoCType.CVE | IoCType.KB | IoCType.ATTACK:
            return value.upper() if detect(value) is ioc_type else None
        case IoCType.ASN:
            asn = _ASN.match(value) or re.match(r"^(\d{1,10})$", value)
            return f"AS{int(asn.group(1))}" if asn and int(asn.group(1)) < 2**32 else None
        case IoCType.MD5 | IoCType.SHA1 | IoCType.SHA256 | IoCType.SHA512:
            ok = _HEX.match(value) and _HASH_LENGTHS.get(len(value)) is ioc_type
            return value.lower() if ok else None
        case IoCType.IPV4 | IoCType.IPV6:
            ip = _parse_ip(value)
            expected = 4 if ioc_type is IoCType.IPV4 else 6
            return str(ip) if ip is not None and ip.version == expected else None
        case IoCType.CIDR:
            network = _parse_cidr(value)
            return str(network) if network is not None else None
        case IoCType.DOMAIN:
            return normalise_domain(value)
        case IoCType.URL:
            return _normalise_url(value)
        case IoCType.EMAIL:
            email = _EMAIL.match(value)
            domain = normalise_domain(email.group(2)) if email else None
            return f"{email.group(1).lower()}@{domain}" if email and domain else None
        case IoCType.PHONE:
            return _normalise_phone(value)
        case IoCType.BTC:
            return value if _is_btc(value) else None


def _normalise_phone(value: str) -> str | None:
    """E.164 form: a leading + and 8 to 15 digits, separators removed."""
    digits = _PHONE_SEPARATORS.sub("", value.strip())
    if digits.startswith("00"):
        digits = "+" + digits[2:]
    if not digits.startswith("+"):
        return None
    number = digits[1:]
    if not number.isdigit() or not 8 <= len(number) <= 15:
        return None
    return f"+{number}"


def normalise_domain(value: str) -> str | None:
    candidate = value.strip().rstrip(".").lower()
    if not candidate or len(candidate) > 253 or "." not in candidate:
        return None
    try:
        candidate = candidate.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    labels = candidate.split(".")
    if not all(_LABEL.match(label) for label in labels):
        return None
    tld = labels[-1]
    if not ((tld.isalpha() and len(tld) >= 2) or tld.startswith("xn--")):
        return None
    return candidate


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return None


def _parse_cidr(
    value: str,
) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    """Parse `address/prefix`; host bits are cleared (strict=False), so 8.8.8.8/24 is 8.8.8.0/24."""
    head, slash, tail = value.partition("/")
    if not slash or "/" in tail or not tail.isdigit():
        return None
    ip = _parse_ip(head)
    if ip is None:
        return None
    max_prefix = 32 if ip.version == 4 else 128
    prefix = int(tail)
    if prefix > max_prefix:
        return None
    try:
        return ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    except ValueError:
        return None


def _normalise_url(value: str) -> str | None:
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme.lower() not in {"http", "https", "ftp"} or not parts.hostname:
        return None
    host = parts.hostname
    ip = _parse_ip(host)
    if ip is not None:
        host_out = f"[{ip}]" if ip.version == 6 else str(ip)
    else:
        domain = normalise_domain(host)
        if domain is None:
            return None
        host_out = domain
    netloc = f"{host_out}:{port}" if port else host_out  # userinfo is dropped on purpose
    return urlunsplit((parts.scheme.lower(), netloc, parts.path, parts.query, parts.fragment))


def _is_btc(value: str) -> bool:
    if _BTC_LEGACY.match(value):
        return _base58check_ok(value)
    if _BTC_BECH32.match(value.lower()) and (value.islower() or value.isupper()):
        return _bech32_ok(value.lower())
    return False


def _base58check_ok(value: str) -> bool:
    number = 0
    for char in value:
        number = number * 58 + _BASE58.index(char)
    raw = number.to_bytes(25, "big") if number < 2**200 else b""
    if len(raw) != 25:
        return False
    payload, checksum = raw[:-4], raw[-4:]
    return hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] == checksum


def _bech32_ok(value: str) -> bool:
    hrp, data = value[:2], value[3:]
    values = [_BECH32_CHARSET.index(char) for char in data]
    generator = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    checksum = 1
    for item in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + values:
        top = checksum >> 25
        checksum = (checksum & 0x1FFFFFF) << 5 ^ item
        for i in range(5):
            checksum ^= generator[i] if (top >> i) & 1 else 0
    return checksum in (1, 0x2BC830A3)  # bech32 (v0) or bech32m (v1+)


# --- validation -------------------------------------------------------------------------


def parse_ioc(raw: str, accepts: Collection[IoCType] | None = None) -> IoC:
    """Detect, refang, normalise and validate user input (FR-IOC-01..03).

    Raises IoCError with a caller-facing message when the input is unusable.
    """
    original = raw
    value = refang(raw.strip()).strip().strip("<>\"'`")
    if not value:
        raise IoCError("Please give an indicator to look up.")
    if len(value) > MAX_VALUE_LENGTH:
        raise IoCError("That value is too long.")

    ioc_type = detect(value)
    if ioc_type is None:
        raise IoCError("This does not look like an indicator Ravn understands.")
    if accepts is not None and ioc_type not in accepts:
        raise IoCError("This command does not accept {kind} values.", kind=ioc_type.value)

    normalised = normalise(ioc_type, value)
    if normalised is None:
        raise IoCError("This {kind} value is malformed.", kind=ioc_type.value)
    _check_public(ioc_type, normalised)
    return IoC(type=ioc_type, value=normalised, original=original)


def _check_public(ioc_type: IoCType, value: str) -> None:
    if ioc_type in (IoCType.IPV4, IoCType.IPV6):
        ip = _parse_ip(value)
        if ip is None or not _is_public_ip(ip):
            raise IoCError("Private, reserved and special-purpose addresses are not looked up.")
    elif ioc_type is IoCType.CIDR:
        network = _parse_cidr(value)
        if network is None or not _is_public_network(network):
            raise IoCError("Private, reserved and special-purpose ranges are not looked up.")
    elif ioc_type is IoCType.DOMAIN:
        _check_public_domain(value)
    elif ioc_type is IoCType.URL:
        host = urlsplit(value).hostname or ""
        ip = _parse_ip(host)
        if ip is not None:
            if not _is_public_ip(ip):
                raise IoCError("Private, reserved and special-purpose addresses are not looked up.")
        else:
            _check_public_domain(host)
    elif ioc_type is IoCType.EMAIL:
        _check_public_domain(value.rpartition("@")[2])


def _is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return ip.is_global and not (
        ip.is_multicast
        or ip.is_reserved
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_private
    )


# The finite set of blocks whose addresses fail `_is_public_ip`, so a whole CIDR can be checked
# for overlap instead of iterating every address (a /8 must not turn into 16M checks).
_NON_PUBLIC_V4 = tuple(
    ipaddress.IPv4Network(block)
    for block in (
        "0.0.0.0/8",  # "this" network / unspecified
        "10.0.0.0/8",  # private
        "100.64.0.0/10",  # shared address space (CGNAT), not global
        "127.0.0.0/8",  # loopback
        "169.254.0.0/16",  # link-local
        "172.16.0.0/12",  # private
        "192.0.0.0/24",  # IETF protocol assignments (covers 192.0.0.0/29 and 192.0.0.170/31)
        "192.0.2.0/24",  # documentation (TEST-NET-1), not global
        "192.168.0.0/16",  # private
        "198.18.0.0/15",  # benchmarking, not global
        "198.51.100.0/24",  # documentation (TEST-NET-2), not global
        "203.0.113.0/24",  # documentation (TEST-NET-3), not global
        "224.0.0.0/4",  # multicast
        "240.0.0.0/4",  # reserved
    )
)
_NON_PUBLIC_V6 = tuple(
    ipaddress.IPv6Network(block)
    for block in (
        "::/128",  # unspecified
        "::1/128",  # loopback
        "::ffff:0.0.0.0/96",  # IPv4-mapped
        "2001:db8::/32",  # documentation, not global
        "fc00::/7",  # unique local (private)
        "fe80::/10",  # link-local
        "ff00::/8",  # multicast
    )
)


def _is_public_network(
    network: ipaddress.IPv4Network | ipaddress.IPv6Network,
) -> bool:
    """True when every address of the block is public — overlap-checked, never iterated."""
    bad = _NON_PUBLIC_V4 if network.version == 4 else _NON_PUBLIC_V6
    return not any(network.overlaps(block) for block in bad)


def _check_public_domain(domain: str) -> None:
    if domain.rsplit(".", 1)[-1] in _SPECIAL_TLDS or domain.endswith(".home.arpa"):
        raise IoCError("Internal and special-use names are not looked up.")


# --- targets: one address, a CIDR block or a range ----------------------------------------


def parse_ip_targets(raw: str, limit: int, *, explode: bool = False) -> list[IoC]:
    """The targets of one address, CIDR block or a-b range (FR-IOC-06, ADR-0030).

    A CIDR block is **one whole-range target** by default: providers that accept `cidr` query
    the entire block in a single call, with no size cap (a range costs one query, not N).
    `explode=True` expands the block to its individual public addresses instead, capped at
    `limit` addresses, so a /8 cannot turn into a hundred million lookups. An a-b range is
    always expanded — providers query CIDR blocks, not ranges. Raises IoCError when the input
    is unusable or an expansion passes the cap.
    """
    text = refang(raw.strip()).strip().strip("<>\"'`")
    if not text:
        raise IoCError("Please give an address, a CIDR block or a range to look up.")
    if "/" in text:
        if not explode:
            return [parse_ioc(text, IP_LIKE_TYPES)]
        addresses = _cidr_addresses(text, limit)
    elif "-" in text:
        addresses = _range_addresses(text, limit)
    else:
        return [parse_ioc(text, IP_LIKE_TYPES)]
    return [_address(value, raw) for value in addresses]


def _address(value: str, original: str) -> IoC:
    ioc_type = IoCType.IPV6 if ":" in value else IoCType.IPV4
    normalised = normalise(ioc_type, value)
    if normalised is None:
        raise IoCError("This is not a valid address: {value}.", value=value)
    _check_public(ioc_type, normalised)
    return IoC(type=ioc_type, value=normalised, original=original)


def _too_many(count: int, limit: int) -> IoCError:
    return IoCError(
        "That expands to {count} addresses; one lookup handles at most {limit}.",
        count=str(count),
        limit=str(limit),
    )


def _cidr_addresses(text: str, limit: int) -> list[str]:
    try:
        network = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise IoCError("This is not a valid CIDR block.") from exc
    # Guard before materialising: hosts() on an IPv6 /64 would never finish.
    if network.num_addresses > limit + 2:
        raise _too_many(max(1, network.num_addresses - 2), limit)
    addresses = [str(ip) for ip in network.hosts()]
    if len(addresses) > limit:
        raise _too_many(len(addresses), limit)
    return addresses


def _range_addresses(text: str, limit: int) -> list[str]:
    head, _, tail = text.partition("-")
    start, end = _parse_ip(head.strip()), _parse_ip(tail.strip())
    if start is None or end is None or start.version != end.version:
        raise IoCError("A range must be two addresses of one family, such as 192.0.2.1-192.0.2.9.")
    first, last = int(start), int(end)
    if last < first:
        raise IoCError("The end of the range comes before its start.")
    if last - first + 1 > limit:
        raise _too_many(last - first + 1, limit)
    factory = ipaddress.IPv4Address if start.version == 4 else ipaddress.IPv6Address
    return [str(factory(value)) for value in range(first, last + 1)]


# --- defanging --------------------------------------------------------------------------

_URL_IN_TEXT = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`]+", re.IGNORECASE)


def defang(ioc: IoC) -> str:
    """Defanged display form, so chat clients never make the indicator clickable."""
    return defang_value(ioc.type, ioc.value)


def defang_value(ioc_type: IoCType, value: str) -> str:
    match ioc_type:
        case IoCType.URL:
            return _defang_url(value)
        case IoCType.DOMAIN:
            return value.replace(".", "[.]")
        case IoCType.IPV4:
            head, _, tail = value.rpartition(".")
            return f"{head}[.]{tail}"
        case IoCType.IPV6:
            index = value.rfind(":")
            return f"{value[:index]}[:]{value[index + 1 :]}"
        case IoCType.EMAIL:
            local, _, domain = value.partition("@")
            return f"{local}[@]{domain.replace('.', '[.]')}"
        case _:
            return value


def _defang_url(url: str) -> str:
    scheme, sep, rest = url.partition("://")
    if not sep:
        return url.replace(".", "[.]")
    scheme = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}.get(scheme.lower(), scheme)
    host, slash, path = rest.partition("/")
    return f"{scheme}[://]{host.replace('.', '[.]')}{slash}{path}"


def defang_text(text: str) -> str:
    """Defang every URL inside free text from a source (untrusted values)."""
    return _URL_IN_TEXT.sub(lambda match: _defang_url(match.group(0)), text)


# --- extraction -------------------------------------------------------------------------

_TOKEN_SPLIT = re.compile(r"[\s,;|\"'<>]+")
_STRIP_CHARS = ".,:;!?()[]{}*`"
_FILE_EXTENSIONS = frozenset(
    {
        "exe",
        "dll",
        "sys",
        "bat",
        "cmd",
        "ps1",
        "psm1",
        "vbs",
        "js",
        "jse",
        "jar",
        "py",
        "pyc",
        "sh",
        "bin",
        "elf",
        "so",
        "dylib",
        "msi",
        "scr",
        "lnk",
        "hta",
        "doc",
        "docx",
        "docm",
        "xls",
        "xlsx",
        "xlsm",
        "ppt",
        "pptx",
        "pdf",
        "rtf",
        "txt",
        "log",
        "md",
        "json",
        "yml",
        "yaml",
        "xml",
        "csv",
        "ini",
        "cfg",
        "conf",
        "zip",
        "rar",
        "gz",
        "tar",
        "iso",
        "img",
        "png",
        "jpg",
        "jpeg",
        "gif",
        "svg",
        "html",
        "htm",
        "php",
        "asp",
        "aspx",
        "jsp",
        "css",
        "dat",
        "tmp",
        "bak",
        "db",
        "sql",
    }
)


def extract_iocs(text: str, limit: int) -> tuple[list[IoC], int]:
    """All distinct, valid IoCs in free text, up to `limit`; returns (iocs, skipped) (FR-IOC-05).

    A bare domain whose "TLD" is a common file extension (``invoice.pdf``) is ignored unless
    it was defanged in the text, which shows the author meant it as an indicator.
    """
    found: dict[tuple[IoCType, str], IoC] = {}
    for token in _TOKEN_SPLIT.split(text):
        candidate = token.strip(_STRIP_CHARS)
        if not candidate:
            continue
        refanged = refang(candidate).strip(_STRIP_CHARS)
        try:
            ioc = parse_ioc(refanged)
        except IoCError:
            continue
        looks_like_file = ioc.value.rsplit(".", 1)[-1] in _FILE_EXTENSIONS
        if ioc.type is IoCType.DOMAIN and refanged == candidate and looks_like_file:
            continue
        found.setdefault((ioc.type, ioc.value), ioc.model_copy(update={"original": candidate}))
    iocs = list(found.values())
    return iocs[:limit], max(0, len(iocs) - limit)


__all__ = [
    "HASH_TYPES",
    "IoCError",
    "defang",
    "defang_text",
    "defang_value",
    "detect",
    "extract_iocs",
    "normalise",
    "parse_ioc",
    "parse_ip_targets",
    "refang",
]
