"""Small helpers shared across Ravn: durations, secrets, limited JSON loading, time."""

from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

SECRETS_DIR = Path("/run/secrets")

_DURATION = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhdw]?)\s*$", re.IGNORECASE)
_UNIT_SECONDS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def utcnow() -> datetime:
    return datetime.now(UTC)


def parse_duration(value: object) -> timedelta:
    """Parse `90`, `90s`, `30m`, `6h`, `24h`, `90d` or `2w` into a timedelta."""
    if isinstance(value, timedelta):
        return value
    if isinstance(value, int | float):
        return timedelta(seconds=float(value))
    if isinstance(value, str):
        match = _DURATION.match(value)
        if match:
            amount, unit = match.groups()
            return timedelta(seconds=float(amount) * _UNIT_SECONDS[unit.lower()])
    raise ValueError(f"invalid duration {value!r}; use e.g. 30m, 6h, 24h or 90d")


def read_secret(name: str, secrets_dir: Path = SECRETS_DIR) -> str | None:
    """Read a value from the environment, else from a Docker secret file named like it."""
    value = os.environ.get(name)
    if value:
        return value
    path = secrets_dir / name.lower()
    if path.is_file():
        return path.read_text(encoding="utf-8").strip() or None
    return None


class JSONLimitError(ValueError):
    """Raised when untrusted JSON breaks a size, depth or count limit."""


def load_json_limited(data: bytes | str, *, max_bytes: int, max_depth: int = 64) -> Any:
    """Parse untrusted JSON with size and nesting-depth limits (NFR-SEC-03)."""
    size = len(data.encode() if isinstance(data, str) else data)
    if size > max_bytes:
        raise JSONLimitError(f"document is {size} bytes; the limit is {max_bytes}")
    try:
        parsed = json.loads(data)
    except RecursionError as exc:
        raise JSONLimitError("document is nested too deeply") from exc
    _check_depth(parsed, max_depth)
    return parsed


def _check_depth(value: Any, max_depth: int) -> None:
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise JSONLimitError(f"document is nested deeper than {max_depth} levels")
        if isinstance(current, dict):
            stack.extend((child, depth + 1) for child in current.values())
        elif isinstance(current, list):
            stack.extend((child, depth + 1) for child in current)
