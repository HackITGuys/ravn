"""The standard IOC response (FR-OUT-07, ADR-0013): one envelope, a flat list of entries."""

from __future__ import annotations

from typing import Any

import pytest

from ravn.core.models import (
    ErrorInfo,
    ErrorType,
    Finding,
    IoC,
    IoCType,
    LookupResult,
    Request,
    Verdict,
)
from ravn.core.output import (
    MAX_DATA_DEPTH,
    MAX_DATA_ITEMS,
    MAX_DATA_STRING,
    LookupEntry,
    LookupResponse,
    entry_of,
    response_of,
    trim_data,
)
from ravn.intel.tlp import TLP
from ravn.util import utcnow

HASH_A = IoC(type=IoCType.SHA256, value="a" * 64, original="a" * 64)
HASH_B = IoC(type=IoCType.SHA256, value="b" * 64, original="b" * 64)


def _finding(ioc: IoC, provider: str, status: str = "ok") -> Finding:
    return Finding.model_validate(
        {
            "provider": provider,
            "provider_name": provider.title(),
            "ioc": ioc.model_dump(mode="json"),
            "status": status,
            "verdict": "malicious" if status == "ok" else "unknown",
            "tlp": "clear",
            "raw": {"provider": provider} if status == "ok" else {},
            "error": None
            if status == "ok"
            else {"code": 403, "type": "http", "message": "access denied by the source"},
            "fetched_at": "2026-01-01T00:00:00Z",
        }
    )


def _result(ioc: IoC, findings: list[Finding]) -> LookupResult:
    return LookupResult(
        id=f"id-{ioc.value[:1]}",
        lookup="hash",
        ioc=ioc,
        request=Request(lookup="hash", kind="lookup", query_tlp=TLP.GREEN),
        findings=findings,
        verdict=Verdict.MALICIOUS if any(f.status == "ok" for f in findings) else Verdict.UNKNOWN,
        tlp=TLP.CLEAR,
        started_at=utcnow(),
        finished_at=utcnow(),
    )


def test_the_entries_are_one_object_per_service_per_indicator() -> None:
    """Two hashes asked of two sources: four entries, each marked by service and item."""
    results = [
        _result(
            HASH_A, [_finding(HASH_A, "virustotal"), _finding(HASH_A, "bazaar", status="error")]
        ),
        _result(HASH_B, [_finding(HASH_B, "virustotal"), _finding(HASH_B, "bazaar")]),
    ]
    response = response_of(results)

    assert isinstance(response, LookupResponse)
    assert response.lookup == "hash" and response.kind == "lookup" and response.targets == 2
    assert [summary.id for summary in response.results] == ["id-a", "id-b"]
    assert [(entry.service, entry.ioc.value) for entry in response.entries] == [
        ("virustotal", "a" * 64),
        ("bazaar", "a" * 64),
        ("virustotal", "b" * 64),
        ("bazaar", "b" * 64),
    ]
    # Every entry has the same base content, so lists from different calls merge cleanly.
    assert len({tuple(LookupEntry.model_fields) for entry in response.entries}) == 1
    assert {entry.result_id for entry in response.entries} == {"id-a", "id-b"}
    assert all(entry.lookup == "hash" and entry.kind == "lookup" for entry in response.entries)


def test_a_failed_lookup_carries_the_standard_error_definition() -> None:
    """The entry's `error` is the HTTP code plus the error type and message (ADR-0013)."""
    result = _result(HASH_A, [_finding(HASH_A, "bazaar", status="error")])
    (entry,) = response_of([result]).entries
    assert entry.status == "error"
    assert entry.error == ErrorInfo(
        code=403, type=ErrorType.HTTP, message="access denied by the source"
    )
    assert entry.error.code == 403 and entry.error.type is ErrorType.HTTP
    assert entry.data == {}


def test_a_successful_entry_has_no_error() -> None:
    result = _result(HASH_A, [_finding(HASH_A, "virustotal")])
    (entry,) = response_of([result]).entries
    assert entry.status == "ok" and entry.error is None
    assert entry.data == {"provider": "virustotal"}
    assert entry.verdict is Verdict.MALICIOUS


def test_entry_of_maps_the_finding_onto_the_entry() -> None:
    finding = _finding(HASH_A, "virustotal")
    result = _result(HASH_A, [finding])
    assert entry_of(result, finding).service == "virustotal"
    assert entry_of(result, finding).ioc == HASH_A


def test_an_empty_response_is_refused() -> None:
    with pytest.raises(ValueError, match="at least one result"):
        response_of([])


# --- the output-side trim (ADR-0017) ------------------------------------------------------


def test_entry_data_is_trimmed_but_the_finding_keeps_the_whole_response() -> None:
    """The stored finding keeps the entire original response; the entry's `data` is slim."""
    raw = {
        "big_string": "x" * (MAX_DATA_STRING + 100),
        "items": list(range(MAX_DATA_ITEMS + 50)),
        "nested": {"level": 1},
    }
    finding = _finding(HASH_A, "virustotal")
    finding = finding.model_copy(update={"raw": raw})
    result = _result(HASH_A, [finding])

    (entry,) = response_of([result]).entries
    assert entry.data["big_string"] == "x" * MAX_DATA_STRING + "…"
    assert entry.data["items"] == list(range(MAX_DATA_ITEMS))
    assert entry.data["nested"] == {"level": 1}
    assert finding.raw == raw  # the stored finding is untouched


def test_trim_data_caps_depth_items_and_scalars() -> None:
    # Past the depth cap a value collapses to the marker.
    deep: dict[str, Any] = {"value": 1}
    for _ in range(MAX_DATA_DEPTH + 2):
        deep = {"child": deep}
    assert trim_data(deep, depth=MAX_DATA_DEPTH) == "…"
    # Lists and objects are capped at MAX_DATA_ITEMS; strings at MAX_DATA_STRING.
    assert trim_data(list(range(MAX_DATA_ITEMS + 1))) == list(range(MAX_DATA_ITEMS))
    assert trim_data({str(i): i for i in range(MAX_DATA_ITEMS + 1)}) == {
        str(i): i for i in range(MAX_DATA_ITEMS)
    }
    assert trim_data("x" * (MAX_DATA_STRING + 1)) == "x" * MAX_DATA_STRING + "…"
    # Scalars pass through untouched.
    assert trim_data("short") == "short"
    assert trim_data(42) == 42
    assert trim_data(None) is None
