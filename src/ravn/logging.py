"""Logging with the eight RFC 5424 severity levels, JSONL files and secret redaction.

See docs/architecture.md §13. Use `get_logger(__name__)`; it returns a logger with
`notice()`, `alert()` and `emergency()` in addition to the standard methods.

Events go to **stdout and stderr** so `docker logs` catches both: stdout carries everything
below WARNING, stderr carries WARNING and above (ADR-0025).
"""

from __future__ import annotations

import json
import logging
import logging.handlers
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

EMERGENCY = 70
ALERT = 60
CRITICAL = logging.CRITICAL  # 50
ERROR = logging.ERROR  # 40
WARNING = logging.WARNING  # 30
NOTICE = 25
INFO = logging.INFO  # 20
DEBUG = logging.DEBUG  # 10

logging.addLevelName(EMERGENCY, "EMERGENCY")
logging.addLevelName(ALERT, "ALERT")
logging.addLevelName(NOTICE, "NOTICE")

SYSLOG_TO_PYTHON = {
    0: EMERGENCY,
    1: ALERT,
    2: CRITICAL,
    3: ERROR,
    4: WARNING,
    5: NOTICE,
    6: INFO,
    7: DEBUG,
}
_NAMES = {
    "EMERGENCY": 0,
    "EMERG": 0,
    "ALERT": 1,
    "CRITICAL": 2,
    "CRIT": 2,
    "ERROR": 3,
    "ERR": 3,
    "WARNING": 4,
    "WARN": 4,
    "NOTICE": 5,
    "INFO": 6,
    "INFORMATIONAL": 6,
    "DEBUG": 7,
}
_THRESHOLDS = [
    (EMERGENCY, 0),
    (ALERT, 1),
    (CRITICAL, 2),
    (ERROR, 3),
    (WARNING, 4),
    (NOTICE, 5),
    (INFO, 6),
]


def parse_level(value: str | int) -> int:
    """Python level for a syslog number (0–7) or name (``NOTICE``, ``warn``, …)."""
    text = str(value).strip().upper()
    if text.isdigit():
        number = int(text)
        if number not in SYSLOG_TO_PYTHON:
            raise ValueError(f"log level must be 0–7, got {value!r}")
        return SYSLOG_TO_PYTHON[number]
    if text not in _NAMES:
        raise ValueError(f"unknown log level {value!r}; use 0–7 or EMERGENCY … DEBUG")
    return SYSLOG_TO_PYTHON[_NAMES[text]]


def severity(levelno: int) -> int:
    """RFC 5424 severity (0–7) for a Python level number."""
    for threshold, sev in _THRESHOLDS:
        if levelno >= threshold:
            return sev
    return 7


class RavnLogger(logging.Logger):
    def notice(self, msg: object, *args: object, **kwargs: Any) -> None:
        if self.isEnabledFor(NOTICE):
            self._log(NOTICE, msg, args, **kwargs)

    def alert(self, msg: object, *args: object, **kwargs: Any) -> None:
        if self.isEnabledFor(ALERT):
            self._log(ALERT, msg, args, **kwargs)

    def emergency(self, msg: object, *args: object, **kwargs: Any) -> None:
        if self.isEnabledFor(EMERGENCY):
            self._log(EMERGENCY, msg, args, **kwargs)


logging.setLoggerClass(RavnLogger)


def get_logger(name: str) -> RavnLogger:
    logger = logging.getLogger(name)
    if not isinstance(logger, RavnLogger):  # created before this module was imported
        raise TypeError(f"logger {name!r} is not a RavnLogger; import ravn.logging first")
    return logger


# --- redaction --------------------------------------------------------------------------


class Redactor:
    """Replaces every registered secret value with ``***`` (NFR-SEC-01)."""

    MIN_LENGTH = 6  # shorter values would redact ordinary text

    def __init__(self) -> None:
        self._secrets: set[str] = set()

    def add(self, *values: str | None) -> None:
        for value in values:
            if value and len(value) >= self.MIN_LENGTH:
                self._secrets.add(value)

    def redact(self, text: str) -> str:
        for secret in sorted(self._secrets, key=len, reverse=True):
            if secret in text:
                text = text.replace(secret, "***")
        return text


REDACTOR = Redactor()


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = REDACTOR.redact(record.getMessage())
        record.args = None
        if record.exc_info and not record.exc_text:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = REDACTOR.redact(record.exc_text)
        return True


class _Below(logging.Filter):
    """Passes only records strictly below `max_level` (stdout gets the quiet events)."""

    def __init__(self, max_level: int) -> None:
        super().__init__()
        self._max_level = max_level

    def filter(self, record: logging.LogRecord) -> bool:
        return record.levelno < self._max_level


# --- formatters -------------------------------------------------------------------------

_STANDARD_ATTRS = frozenset(
    vars(logging.LogRecord("", 0, "", 0, "", None, None)).keys() | {"message", "asctime"}
)


def _extras(record: logging.LogRecord) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in vars(record).items():
        if key in _STANDARD_ATTRS or key.startswith("_"):
            continue
        out[key] = REDACTOR.redact(value) if isinstance(value, str) else value
    return out


class JsonlFormatter(logging.Formatter):
    """One JSON object per line. Newlines inside values are escaped by json.dumps."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, UTC)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"),
            "level": record.levelname,
            "severity": severity(record.levelno),
            "logger": record.name,
            "msg": record.getMessage(),
        }
        payload.update(_extras(record))
        if record.exc_info and not record.exc_text:
            record.exc_text = self.formatException(record.exc_info)
        if record.exc_text:
            payload["exc"] = record.exc_text
        return json.dumps(payload, ensure_ascii=False, default=str)


class TextFormatter(logging.Formatter):
    def __init__(self) -> None:
        super().__init__("%(asctime)s %(levelname)-9s %(name)s: %(message)s")

    def format(self, record: logging.LogRecord) -> str:
        text = super().format(record)
        extras = _extras(record)
        if extras:
            text += " " + " ".join(f"{key}={value}" for key, value in extras.items())
        return text


# Third-party loggers that would otherwise log URLs (with API keys in query strings) or chatter.
_QUIET = {
    "httpx": WARNING,
    "httpcore": WARNING,
    "urllib3": WARNING,
    "requests": WARNING,
    "uvicorn.access": WARNING,
    "asyncio": WARNING,
    "stix2": WARNING,
    "taxii2client": WARNING,
}


def setup_logging(
    level: int,
    *,
    log_file: Path | None = None,
    max_bytes: int = 10 * 1024 * 1024,
    backup_count: int = 5,
    stdout_format: str = "text",
) -> None:
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
    root.setLevel(level)

    # Docker captures both streams: stdout for the quiet events, stderr for WARNING and above,
    # so `docker logs` shows everything and `docker logs 2>&1 >/dev/null`-style filtering works.
    formatter = JsonlFormatter() if stdout_format == "json" else TextFormatter()

    stdout = logging.StreamHandler(sys.stdout)
    stdout.setFormatter(formatter)
    stdout.addFilter(RedactingFilter())
    stdout.addFilter(_Below(WARNING))
    root.addHandler(stdout)

    stderr = logging.StreamHandler(sys.stderr)
    stderr.setFormatter(formatter)
    stderr.setLevel(WARNING)
    stderr.addFilter(RedactingFilter())
    root.addHandler(stderr)

    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.handlers.RotatingFileHandler(
            log_file, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8"
        )
        file_handler.setFormatter(JsonlFormatter())
        file_handler.addFilter(RedactingFilter())
        root.addHandler(file_handler)

    for name, minimum in _QUIET.items():
        logging.getLogger(name).setLevel(max(level, minimum))
