"""Logging (NFR-OPS-01/02, NFR-SEC-01)."""

from __future__ import annotations

import io
import json
import logging
from pathlib import Path

import pytest

from ravn.logging import (
    REDACTOR,
    JsonlFormatter,
    RedactingFilter,
    get_logger,
    parse_level,
    setup_logging,
    severity,
)


@pytest.mark.parametrize(
    ("value", "python_level"),
    [("0", 70), ("5", 25), ("7", 10), ("NOTICE", 25), ("warn", 30), ("emergency", 70), (6, 20)],
)
def test_parse_level(value: str | int, python_level: int) -> None:
    assert parse_level(value) == python_level


@pytest.mark.parametrize("value", ["8", "-1", "LOUD"])
def test_parse_level_rejects(value: str) -> None:
    with pytest.raises(ValueError):
        parse_level(value)


def test_severity_mapping() -> None:
    assert [severity(lvl) for lvl in (70, 60, 50, 40, 30, 25, 20, 10)] == list(range(8))


def _capture() -> tuple[logging.Logger, io.StringIO]:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonlFormatter())
    handler.addFilter(RedactingFilter())
    logger = get_logger("ravn.test.capture")
    logger.handlers = [handler]
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    return logger, stream


def test_jsonl_is_one_object_per_line_with_redaction() -> None:
    REDACTOR.add("super-secret-key-123")
    logger, stream = _capture()
    logger.notice("line one\nline two with super-secret-key-123", extra={"task": "ip"})
    try:
        raise ValueError("failed with super-secret-key-123")
    except ValueError:
        logger.exception("oops")
    lines = stream.getvalue().splitlines()
    assert len(lines) == 2
    first, second = (json.loads(line) for line in lines)
    assert first["level"] == "NOTICE" and first["severity"] == 5 and first["task"] == "ip"
    assert "super-secret" not in stream.getvalue()
    assert "***" in first["msg"] and "***" in second["exc"]


def test_default_level_is_notice(tmp_path: Path) -> None:
    log_file = tmp_path / "logs" / "ravn.jsonl"
    setup_logging(parse_level("NOTICE"), log_file=log_file)
    logger = get_logger("ravn.test.default")
    logger.info("hidden")
    logger.notice("shown")
    for handler in logging.getLogger().handlers:
        handler.flush()
    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["msg"] for line in lines] == ["shown"]
    assert logging.getLogger("httpx").level >= logging.WARNING  # URLs may contain keys
    for handler in list(logging.getLogger().handlers):
        handler.close()
        logging.getLogger().removeHandler(handler)


def test_setup_logging_splits_stdout_and_stderr(capsys: pytest.CaptureFixture[str]) -> None:
    """Docker catches both streams (ADR-0025): quiet events to stdout, WARNING+ to stderr."""
    setup_logging(parse_level("DEBUG"))
    try:
        logger = get_logger("ravn.test.split")
        logger.info("quiet-event")
        logger.warning("loud-event")
        logger.error("error-event")
        for handler in logging.getLogger().handlers:
            handler.flush()
        out, err = capsys.readouterr()
        assert "quiet-event" in out
        assert "loud-event" not in out and "error-event" not in out
        assert "loud-event" in err and "error-event" in err
        assert "quiet-event" not in err
    finally:
        for handler in list(logging.getLogger().handlers):
            handler.close()
            logging.getLogger().removeHandler(handler)
