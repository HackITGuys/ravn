"""The standard IOC response (FR-OUT-07, ADR-0013): one envelope, a flat list of entries."""

from __future__ import annotations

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
from ravn.core.output import LookupEntry, LookupResponse, entry_of, response_of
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
