"""Configured sinks that receive a finished task (ADR-0010, docs/configuration.md).

A subscriber is a *destination an operator configured*, never a URL a caller sends: Ravn
must not fetch user-supplied addresses (NFR-SEC-02). Three kinds exist:

- `log`     write one NOTICE line, for a container log collector
- `spool`   append one JSON line per publication to a file, for a log shipper
- `webhook` POST the finished task as JSON to a URL fixed in the configuration file

Publishing never fails a task: a sink that is down is logged and skipped.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Literal

import httpx
import yaml
from pydantic import BaseModel, ConfigDict, Field

from ravn.logging import get_logger
from ravn.util import utcnow

log = get_logger(__name__)

SUBSCRIBER_NAME_PATTERN = r"^[a-z0-9_-]{1,32}$"
WEBHOOK_TIMEOUT_SECONDS = 10.0


class SubscriberDef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=SUBSCRIBER_NAME_PATTERN)
    kind: Literal["log", "spool", "webhook"]
    url: str | None = None
    """`webhook` only: https URL. It is configuration, so it cannot be attacker-chosen."""
    path: Path | None = None
    """`spool` only: file the JSON lines are appended to."""


class SubscriberFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    subscribers: list[SubscriberDef] = []


class SubscriberFileError(ValueError):
    pass


def load_subscribers(path: Path) -> dict[str, SubscriberDef]:
    """The configured sinks by name. A missing file means "no subscribers"."""
    if not path.is_file():
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        parsed = SubscriberFile.model_validate(data)
    except (yaml.YAMLError, ValueError) as exc:
        raise SubscriberFileError(f"{path}: {exc}") from exc
    subscribers: dict[str, SubscriberDef] = {}
    for subscriber in parsed.subscribers:
        if subscriber.name in subscribers:
            raise SubscriberFileError(f"{path}: duplicate subscriber {subscriber.name!r}")
        subscribers[subscriber.name] = subscriber
    return subscribers


def validate_subscribers(subscribers: Mapping[str, SubscriberDef]) -> list[str]:
    """Problems with the configured sinks, as readable messages."""
    problems: list[str] = []
    for subscriber in subscribers.values():
        where = f"subscriber {subscriber.name!r}"
        if subscriber.kind == "webhook":
            if not subscriber.url:
                problems.append(f"{where}: a webhook needs a url")
            elif not subscriber.url.startswith("https://"):
                problems.append(f"{where}: a webhook url must start with https://")
        elif subscriber.url:
            problems.append(f"{where}: only a webhook takes a url")
        if subscriber.kind == "spool" and not subscriber.path:
            problems.append(f"{where}: a spool needs a path")
        elif subscriber.path and subscriber.kind != "spool":
            problems.append(f"{where}: only a spool takes a path")
    return problems


class Publisher:
    """Fan-out of one finished task to the sinks the caller named."""

    def __init__(
        self,
        subscribers: Mapping[str, SubscriberDef],
        client: httpx.AsyncClient,
        *,
        timeout_seconds: float = WEBHOOK_TIMEOUT_SECONDS,
    ) -> None:
        self.subscribers = dict(subscribers)
        self._http = client
        self._timeout = timeout_seconds

    def names(self) -> set[str]:
        return set(self.subscribers)

    def unknown(self, requested: Iterable[str]) -> list[str]:
        return sorted(set(requested) - self.names())

    async def publish(self, payload: dict[str, Any], names: Iterable[str]) -> list[str]:
        """Deliver `payload` to each named sink; returns the names that failed."""
        failed: list[str] = []
        for name in names:
            subscriber = self.subscribers.get(name)
            if subscriber is None:
                failed.append(name)
                continue
            try:
                await self._deliver(subscriber, payload)
            except Exception:
                log.warning(
                    "subscriber delivery failed",
                    extra={"subscriber": name, "kind": subscriber.kind},
                    exc_info=True,
                )
                failed.append(name)
        return failed

    async def _deliver(self, subscriber: SubscriberDef, payload: dict[str, Any]) -> None:
        match subscriber.kind:
            case "log":
                log.notice(
                    "task published",
                    extra={
                        "subscriber": subscriber.name,
                        "task_id": payload.get("id"),
                        "state": payload.get("state"),
                    },
                )
            case "spool":
                await self._spool(subscriber, payload)
            case "webhook":
                await self._webhook(subscriber, payload)

    async def _spool(self, subscriber: SubscriberDef, payload: dict[str, Any]) -> None:
        if subscriber.path is None:
            raise ValueError(f"subscriber {subscriber.name!r} has no path")
        line = json.dumps({**payload, "published_at": utcnow().isoformat()}, ensure_ascii=False)
        await asyncio.to_thread(_append_line, subscriber.path, line)

    async def _webhook(self, subscriber: SubscriberDef, payload: dict[str, Any]) -> None:
        if subscriber.url is None:
            raise ValueError(f"subscriber {subscriber.name!r} has no url")
        response = await self._http.post(
            subscriber.url, json=payload, timeout=self._timeout, follow_redirects=False
        )
        response.raise_for_status()


def _append_line(path: Path, line: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
