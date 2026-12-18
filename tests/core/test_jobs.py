"""Tasks: creation, event log, callback delivery (src/ravn/core/jobs.py, ADR-0022)."""

from __future__ import annotations

import httpx
import respx

from ravn.core import callbacks as cb
from ravn.core.callbacks import verify_signature
from ravn.core.jobs import JobState, TargetState
from ravn.services import Services


async def test_task_runs_to_finished_with_event_log(services: Services) -> None:
    job, secret = services.runner.create_task("8.8.8.8 example.com")
    assert secret is None
    await services.runner.drain()
    stored = await services.tasks.get(job.id)
    assert stored is not None
    assert stored.state == JobState.FINISHED
    assert stored.counts[TargetState.FINISHED.value] == 2
    assert all(t.result_id for t in stored.targets)
    events = await services.tasks.events(job.id)
    kinds = [e.kind for e in events]
    assert kinds[0] == "queued" and "finished" in kinds


async def test_task_with_unsupported_indicator_marks_target(services: Services) -> None:
    job, _ = services.runner.create_task("there are no indicators here")
    await services.runner.drain()
    stored = await services.tasks.get(job.id)
    assert stored is not None
    assert stored.targets == []


async def test_task_registers_callback_and_delivers_signed(services: Services, monkeypatch) -> None:
    monkeypatch.setattr(cb, "_RETRY_DELAY_SECONDS", 0)
    with respx.mock:
        route = respx.post("https://bot.example.com/hook").mock(return_value=httpx.Response(200))
        job, secret = services.runner.create_task(
            "8.8.8.8", callback_url="https://bot.example.com/hook"
        )
        assert secret is not None
        await services.runner.drain()
        stored = await services.tasks.get(job.id)
        assert stored is not None and stored.callback_url == "https://bot.example.com/hook"
        assert stored.callback_secret_hash is not None and secret not in stored.model_dump_json()
    assert route.called
    request = route.calls[0].request
    ts = request.headers["X-Ravn-Timestamp"]
    sig = request.headers["X-Ravn-Signature"]
    assert verify_signature(secret, ts, request.content, sig)  # type: ignore[arg-type]


async def test_task_delivers_pieces_then_the_whole_document(
    services: Services, monkeypatch
) -> None:
    """ADR-0025: with a callback the bot gets one signed POST per finished target (piece by
    piece) and a final POST with the whole task document."""
    monkeypatch.setattr(cb, "_RETRY_DELAY_SECONDS", 0)
    with respx.mock:
        route = respx.post("https://bot.example.com/hook").mock(return_value=httpx.Response(200))
        job, secret = services.runner.create_task(
            "8.8.8.8 example.com", callback_url="https://bot.example.com/hook"
        )
        await services.runner.drain()
    assert route.call_count == 3  # two target pieces + the final task document
    for call in route.calls:
        request = call.request
        assert verify_signature(
            secret,  # type: ignore[arg-type]
            request.headers["X-Ravn-Timestamp"],
            request.content,
            request.headers["X-Ravn-Signature"],
        )
    import json

    bodies = [json.loads(call.request.content) for call in route.calls]
    pieces, final = bodies[:2], bodies[2]
    assert all("target" in piece and "result" in piece for piece in pieces)
    assert {piece["target"]["value"] for piece in pieces} == {"8.8.8.8", "example.com"}
    assert all(piece["result"]["verdict"] == "unknown" for piece in pieces)
    assert final["id"] == job.id and final["state"] == "finished" and "targets" in final


async def test_task_callback_url_must_be_https(services: Services) -> None:
    import pytest

    from ravn.core.callbacks import CallbackError

    with pytest.raises(CallbackError):
        services.runner.create_task("8.8.8.8", callback_url="http://x.example.com")


async def test_task_without_callback_master_secret_refuses_registration(
    settings_factory, db, fake_redis
) -> None:
    import pytest

    from ravn.core.callbacks import CallbackError
    from ravn.services import build_services

    settings = settings_factory(callback_master_secret=None)
    svc = build_services(settings, database=db, redis_client=fake_redis)
    with pytest.raises(CallbackError):
        svc.runner.create_task("8.8.8.8", callback_url="https://bot.example.com/h")
    await svc.aclose()
