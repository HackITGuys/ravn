"""Lookup files: loading, overriding, validation (src/ravn/core/lookups.py)."""

from __future__ import annotations

from pathlib import Path

import pytest

from ravn.core.lookups import LookupFileError, load_lookups, validate_lookups
from ravn.core.models import IoCType

REPO = Path(__file__).resolve().parents[2]


def test_builtin_functions_load() -> None:
    functions = load_lookups([REPO / "lookups"])
    assert len(functions) == 8
    assert functions.get("ip") is not None
    assert functions.function_for(IoCType.IPV4) is not None
    assert functions.function_for(IoCType.IPV4).name == "ip"  # type: ignore[union-attr]
    assert functions.function_for(IoCType.CVE).name == "vulnerability"  # type: ignore[union-attr]
    assert functions.function_for(IoCType.EMAIL).name == "email"  # type: ignore[union-attr]
    assert functions.function_for(IoCType.ASN).name == "asn"  # type: ignore[union-attr]
    assert functions.function_for(IoCType.PHONE).name == "phone"  # type: ignore[union-attr]
    assert validate_lookups(functions) == []


def test_extra_directory_overrides_by_name(tmp_path: Path) -> None:
    (tmp_path / "ip.yaml").write_text(
        'name: ip\ndescription: "custom ip function"\naccepts: [ipv4]\n', encoding="utf-8"
    )
    functions = load_lookups([REPO / "lookups", tmp_path])
    assert functions.get("ip") is not None
    assert functions.get("ip").description == "custom ip function"  # type: ignore[union-attr]


def test_a_file_that_is_not_a_mapping_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "bad.yaml").write_text("- just\n- a\n- list\n", encoding="utf-8")
    with pytest.raises(LookupFileError):
        load_lookups([tmp_path])


def test_unknown_ioc_type_is_rejected(tmp_path: Path) -> None:
    (tmp_path / "bad.yaml").write_text(
        'name: bad\ndescription: "x"\naccepts: [nonsense]\n', encoding="utf-8"
    )
    with pytest.raises(LookupFileError):
        load_lookups([tmp_path])


def test_missing_directory_is_skipped() -> None:
    functions = load_lookups([Path("/nonexistent-dir")])
    assert len(functions) == 0
