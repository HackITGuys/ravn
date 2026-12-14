"""Sibling hashes of one file: an MD5 lookup that also returns the SHA1/SHA256 is one file.

Providers report the other hash algorithms of the file they answered about (VirusTotal's
`md5`/`sha1`/`sha256` attributes, MalwareBazaar's `*_hash` fields, YARAify's metadata). The
engine uses them to deduplicate lookups: if the MD5 and the SHA256 of the same sample are
both in a request, only one of them needs to be asked of the sources.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from ravn.core.ioc import normalise
from ravn.core.models import Finding, IoC, IoCType

_KEY_TYPES = {
    "md5": IoCType.MD5,
    "sha1": IoCType.SHA1,
    "sha256": IoCType.SHA256,
    "sha512": IoCType.SHA512,
    "md5_hash": IoCType.MD5,
    "sha1_hash": IoCType.SHA1,
    "sha256_hash": IoCType.SHA256,
    "sha512_hash": IoCType.SHA512,
}


MAX_DEPTH = 3
"""How deep into a raw payload to look for hashes.

Provider-reported hashes sit near the top (VT `attributes`, abuse.ch `data[0]`, YARAify
`data.metadata`). Deeper values — e.g. VirusTotal's per-PE-stream or per-section MD5s —
are parts of the file, not identifiers of it, and must not index the reply under them.
"""


def related_hashes(findings: Iterable[Finding]) -> list[IoC]:
    """Every valid hash of any algorithm found in the findings' raw payloads, normalised."""
    found: dict[tuple[IoCType, str], IoC] = {}
    for finding in findings:
        _collect(finding.raw, found, depth=0)
    return list(found.values())


def _collect(node: Any, found: dict[tuple[IoCType, str], IoC], *, depth: int) -> None:
    if depth > MAX_DEPTH:
        return
    if isinstance(node, dict):
        for key, value in node.items():
            ioc_type = _KEY_TYPES.get(str(key).lower())
            if ioc_type is not None and isinstance(value, str):
                normalised = normalise(ioc_type, value)
                if normalised is not None:
                    found.setdefault(
                        (ioc_type, normalised),
                        IoC(type=ioc_type, value=normalised, original=value),
                    )
            _collect(value, found, depth=depth + 1)
    elif isinstance(node, list):
        for item in node:
            _collect(item, found, depth=depth + 1)


__all__ = ["related_hashes"]
