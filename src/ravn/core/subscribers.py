"""Configured sinks that receive a finished task (ADR-0010, ADR-0018, docs/configuration.md).

A subscriber is a *destination an operator configured*, never a URL a caller sends: Ravn
must not fetch user-supplied addresses (NFR-SEC-02). The kinds are:

- `log`         write one NOTICE line, for a container log collector
- `spool`       append one JSON line per publication to a file, for a log shipper
- `webhook`     POST the finished task as JSON to an `https://` URL (`url`, or `url_env`
                naming the environment variable that holds the URL when it embeds a secret)
- `mattermost` / `slack` / `discord` / `teams`
                POST a rendered text alert to the platform's incoming webhook. The webhook
                URL embeds the token, so it is always read from the environment variable
                named in `url_env`, never stored in this file (NFR-SEC-01)
- `slack_app` / `mattermost_app` / `teams_app`
                POST the raw task document as a bot (ADR-0020). When the task carries an
                `origin` for that platform, the answer is a reply to the origin's message
                (`thread_ts` / `root_id` / Bot Framework `replyToId`); otherwise it goes to
                the configured `channel_id`. `slack_app` talks to the fixed Slack API base,
                `mattermost_app` to the configured `server`, `teams_app` to the Bot Framework
                service URL in `url_env`; the bot token is in `token_env`
- `discord_app` POST to the fixed Discord API base as a bot (`token_env` holds the bot
                token) to the configured `channel_id`; when the task carries a Discord
                `origin` with a `message_id`, it replies to that message inline instead
                (a `message_reference`, ADR-0020)
- `mqtt`        publish to a `topic` on every server in `servers` (paho-mqtt, one-shot)
- `ntfy`        POST to a topic on an NTFY server, with a bearer token (`token_env`), with
                a username/password (`username_env`/`password_env`, Basic auth), or without
                any credential

Publishing never fails a task: a sink that is down is logged and skipped.
"""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any, Literal

import httpx
import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from ravn.core import alerts
from ravn.core.alerts import MqttServer
from ravn.core.models import Origin
from ravn.logging import get_logger
from ravn.util import read_secret, utcnow

log = get_logger(__name__)

SUBSCRIBER_NAME_PATTERN = r"^[a-z0-9_-]{1,32}$"
ENV_NAME_PATTERN = r"^[A-Za-z_][A-Za-z0-9_]{0,63}$"
CHANNEL_ID_PATTERN = r"^\d{17,20}$"
THEME_COLOR_PATTERN = r"^[0-9A-Fa-f]{6}$"
MQTT_TOPIC_PATTERN = r"^[^+#\x00]{1,256}$"
NTFY_TOPIC_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9\-_.]{0,63}$"
NTFY_PRIORITIES = frozenset({"1", "2", "3", "4", "5", "min", "low", "default", "high", "max"})
WEBHOOK_TIMEOUT_SECONDS = 10.0

SubscriberKind = Literal[
    "log",
    "spool",
    "webhook",
    "mattermost",
    "slack",
    "discord",
    "teams",
    "discord_app",
    "slack_app",
    "mattermost_app",
    "teams_app",
    "mqtt",
    "ntfy",
]

# Every optional field of SubscriberDef, and which kinds may set it. `required` lists the
# fields a kind cannot work without. Validation reports a field a kind does not take.
_OPTIONAL_FIELDS = (
    "url",
    "url_env",
    "path",
    "channel",
    "username",
    "theme_color",
    "title",
    "token_env",
    "channel_id",
    "server",
    "topic",
    "format",
    "qos",
    "retain",
    "servers",
    "username_env",
    "password_env",
    "priority",
)
_KIND_FIELDS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "log": (frozenset(), frozenset()),
    "spool": (frozenset({"path"}), frozenset()),
    "webhook": (frozenset(), frozenset({"url", "url_env"})),
    "mattermost": (frozenset({"url_env"}), frozenset({"channel", "username"})),
    "slack": (frozenset({"url_env"}), frozenset({"channel", "username"})),
    "discord": (frozenset({"url_env"}), frozenset({"username"})),
    "teams": (frozenset({"url_env"}), frozenset({"theme_color", "title"})),
    "discord_app": (frozenset({"token_env", "channel_id"}), frozenset()),
    "slack_app": (frozenset({"token_env"}), frozenset({"channel_id"})),
    "mattermost_app": (frozenset({"token_env", "server"}), frozenset({"channel_id"})),
    "teams_app": (frozenset({"url_env", "token_env"}), frozenset({"channel_id"})),
    "mqtt": (frozenset({"topic", "servers"}), frozenset({"qos", "retain", "format"})),
    "ntfy": (
        frozenset({"server", "topic"}),
        frozenset({"title", "priority", "token_env", "username_env", "password_env", "format"}),
    ),
}
_CHAT_WEBHOOK_KINDS = ("mattermost", "slack", "discord", "teams")

_APP_KINDS: dict[str, str] = {
    """App-bot kinds mapped to the platform an `origin` names (ADR-0020)."""
    "slack_app": "slack",
    "mattermost_app": "mattermost",
    "teams_app": "teams",
    "discord_app": "discord",
}


class SubscriberDef(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(pattern=SUBSCRIBER_NAME_PATTERN)
    kind: SubscriberKind
    url: str | None = None
    """`webhook` only: https URL in the file. Prefer `url_env` when it embeds a secret."""

    url_env: str | None = None
    """The environment variable (or /run/secrets file) holding the destination URL.
    `webhook`, the chat webhook kinds and `teams_app` (the Bot Framework service URL);
    required for the chat webhook kinds and `teams_app`, whose URLs embed the token and so
    must never sit in this file."""

    path: Path | None = None
    """`spool` only: file the JSON lines are appended to."""

    channel: str | None = None
    """`mattermost`/`slack`: override the webhook's default channel."""

    username: str | None = None
    """`mattermost`/`slack`/`discord` (webhook): display name of the poster."""

    theme_color: str | None = None
    """`teams`: MessageCard theme color, six hex digits."""

    title: str | None = None
    """`teams`/`ntfy`: alert title. Default names the task and its state."""

    token_env: str | None = None
    """`*_app` kinds: the bot token; `ntfy`: an access token sent as Bearer."""

    channel_id: str | None = None
    """`discord_app` (required, a snowflake) and the `*_app` kinds (optional fallback): the
    channel the bot posts to when the task has no `origin` for its platform, or the
    conversation id for `teams_app`."""

    server: str | None = None
    """`ntfy`: base URL of the NTFY server, https only. `mattermost_app`: the self-hosted
    Mattermost base URL, https only."""

    topic: str | None = None
    """`mqtt`/`ntfy`: the topic to publish to."""

    format: Literal["text", "json"] = "text"
    """`mqtt`/`ntfy`: `text` sends the rendered alert, `json` the full task document."""

    qos: int = Field(default=0, ge=0, le=2)
    """`mqtt`: publish QoS."""

    retain: bool = False
    """`mqtt`: ask the broker to retain the message."""

    servers: list[MqttServer] = []
    """`mqtt`: the brokers to publish to."""

    username_env: str | None = None
    """`ntfy`: Basic auth user. MQTT credentials are per server, in `servers[]`."""

    password_env: str | None = None
    """`ntfy`: Basic auth password; needs `username_env`. With neither, ntfy is anonymous."""

    priority: str | None = None
    """`ntfy`: message priority, 1-5 or min/low/default/high/max."""

    @field_validator("server")
    @classmethod
    def _strip_slash(cls, value: str | None) -> str | None:
        return value.rstrip("/") if value else None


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


def subscriber_secret_names(subscribers: Mapping[str, SubscriberDef]) -> list[str]:
    """Every environment variable the configured sinks read a secret from, for redaction."""
    names: set[str] = set()
    for subscriber in subscribers.values():
        for field in ("url_env", "token_env", "username_env", "password_env"):
            value = getattr(subscriber, field)
            if value:
                names.add(value)
        for server in subscriber.servers:
            if server.username_env:
                names.add(server.username_env)
            if server.password_env:
                names.add(server.password_env)
    return sorted(names)


def _is_set(field: str, value: Any) -> bool:
    """Whether an optional field carries a value (defaults do not count as set)."""
    if field == "qos":
        return bool(value != 0)
    if field == "retain":
        return value is True
    if field == "format":
        return bool(value != "text")
    return bool(value not in (None, "", []))


def _check_env_name(where: str, field: str, value: str | None, problems: list[str]) -> None:
    if value is not None and not re.match(ENV_NAME_PATTERN, value):
        problems.append(f"{where}: {field} {value!r} is not a valid variable name")


def validate_subscribers(
    subscribers: Mapping[str, SubscriberDef],
    *,
    secret_lookup: Callable[[str], str | None] = read_secret,
) -> list[str]:
    """Problems with the configured sinks, as readable messages. Secret values are never
    part of a message; only the variable names are, and only to say they are missing."""

    problems: list[str] = []
    for subscriber in subscribers.values():
        where = f"subscriber {subscriber.name!r}"
        required, allowed = _KIND_FIELDS[subscriber.kind]
        for field in _OPTIONAL_FIELDS:
            value = getattr(subscriber, field)
            if field in required:
                if not _is_set(field, value):
                    problems.append(f"{where}: a {subscriber.kind} needs a {field}")
            elif field not in allowed and _is_set(field, value):
                problems.append(f"{where}: a {subscriber.kind} does not take {field}")
        for field in ("url_env", "token_env", "username_env", "password_env"):
            _check_env_name(where, field, getattr(subscriber, field), problems)
        for server in subscriber.servers:
            for field in ("username_env", "password_env"):
                server_where = f"{where} server {server.host}"
                _check_env_name(server_where, field, getattr(server, field), problems)

        if subscriber.kind == "webhook":
            if subscriber.url and subscriber.url_env:
                problems.append(f"{where}: set either url or url_env, not both")
            elif not subscriber.url and not subscriber.url_env:
                problems.append(f"{where}: a webhook needs a url or a url_env")
        if subscriber.url and not subscriber.url.startswith("https://"):
            problems.append(f"{where}: a webhook url must start with https://")
        if subscriber.url_env:
            value = secret_lookup(subscriber.url_env)
            if value is None:
                problems.append(
                    f"{where}: environment variable {subscriber.url_env} (url_env) is not set"
                )
            elif not value.startswith("https://"):
                problems.append(
                    f"{where}: the URL in {subscriber.url_env} must start with https://"
                )
        if subscriber.token_env and secret_lookup(subscriber.token_env) is None:
            problems.append(
                f"{where}: environment variable {subscriber.token_env} (token_env) is not set"
            )
        if (
            subscriber.kind == "discord_app"
            and subscriber.channel_id
            and not re.match(CHANNEL_ID_PATTERN, subscriber.channel_id)
        ):
            problems.append(f"{where}: channel_id must be a Discord snowflake (17-20 digits)")
        if subscriber.server and not subscriber.server.startswith("https://"):
            problems.append(f"{where}: the server must start with https://")
        if (
            subscriber.kind == "teams"
            and subscriber.theme_color
            and not re.match(THEME_COLOR_PATTERN, subscriber.theme_color)
        ):
            problems.append(f"{where}: theme_color must be six hex digits, e.g. 0072C6")
        if subscriber.kind == "mqtt":
            if subscriber.topic and not re.match(MQTT_TOPIC_PATTERN, subscriber.topic):
                problems.append(f"{where}: topic must be 1-256 chars without +, # or NUL")
            if not subscriber.servers:
                problems.append(f"{where}: an mqtt subscriber needs at least one server")
            for server in subscriber.servers:
                for field in ("username_env", "password_env"):
                    env_name = getattr(server, field)
                    if env_name and secret_lookup(env_name) is None:
                        problems.append(
                            f"{where}: environment variable {env_name} (server {field}) is not set"
                        )
        if subscriber.kind == "ntfy":
            if subscriber.topic and not re.match(NTFY_TOPIC_PATTERN, subscriber.topic):
                problems.append(f"{where}: topic must be letters, digits, - _ . (max 64 chars)")
            if subscriber.priority and subscriber.priority not in NTFY_PRIORITIES:
                problems.append(f"{where}: priority must be 1-5 or min/low/default/high/max")
            if subscriber.token_env and (subscriber.username_env or subscriber.password_env):
                problems.append(f"{where}: use token_env or username_env/password_env, not both")
            if subscriber.password_env and not subscriber.username_env:
                problems.append(f"{where}: password_env needs a username_env")
            for field in ("token_env", "username_env", "password_env"):
                env_name = getattr(subscriber, field)
                if env_name and secret_lookup(env_name) is None:
                    problems.append(
                        f"{where}: environment variable {env_name} ({field}) is not set"
                    )
    return problems


class Publisher:
    """Fan-out of one finished task to the sinks the caller named."""

    def __init__(
        self,
        subscribers: Mapping[str, SubscriberDef],
        client: httpx.AsyncClient,
        *,
        timeout_seconds: float = WEBHOOK_TIMEOUT_SECONDS,
        secrets: Mapping[str, str] | None = None,
    ) -> None:
        self.subscribers = dict(subscribers)
        self._http = client
        self._timeout = timeout_seconds
        self._secrets = dict(secrets) if secrets is not None else None
        """Resolved secret values by variable name. None: resolve at delivery via read_secret."""

    def names(self) -> set[str]:
        return set(self.subscribers)

    def unknown(self, requested: Iterable[str]) -> list[str]:
        return sorted(set(requested) - self.names())

    def _secret(self, name: str) -> str:
        value = self._secrets.get(name) if self._secrets is not None else read_secret(name)
        if not value:
            # The variable name only; never the value (NFR-SEC-01).
            raise ValueError(f"secret {name} is not set")
        return value

    def _secrets_for(self, names: Iterable[str | None]) -> dict[str, str]:
        return {name: self._secret(name) for name in names if name}

    def _webhook_url(self, subscriber: SubscriberDef) -> str:
        if subscriber.url:
            url = subscriber.url
        elif subscriber.url_env:
            url = self._secret(subscriber.url_env)
        else:
            raise ValueError(f"subscriber {subscriber.name!r} has no url")
        if not url.startswith("https://"):
            raise ValueError(f"subscriber {subscriber.name!r}: the url must start with https://")
        return url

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
            except Exception as exc:
                extra: dict[str, Any] = {
                    "subscriber": name,
                    "kind": subscriber.kind,
                    "error": type(exc).__name__,
                }
                if isinstance(exc, httpx.HTTPStatusError):
                    extra["status"] = exc.response.status_code
                if isinstance(exc, httpx.HTTPError):
                    # httpx error text embeds the request URL, which for a webhook holds the
                    # token: log the class and status, never the traceback (NFR-SEC-01).
                    log.warning("subscriber delivery failed", extra=extra)
                else:
                    log.warning("subscriber delivery failed", extra=extra, exc_info=True)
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
                await alerts.post_json(
                    self._http,
                    self._webhook_url(subscriber),
                    payload,
                    timeout_seconds=self._timeout,
                )
            case "mattermost" | "slack" | "discord" | "teams":
                await self._chat(subscriber, payload)
            case "discord_app":
                await self._discord_app(subscriber, payload)
            case "slack_app":
                await self._slack_app(subscriber, payload)
            case "mattermost_app":
                await self._mattermost_app(subscriber, payload)
            case "teams_app":
                await self._teams_app(subscriber, payload)
            case "mqtt":
                await self._mqtt(subscriber, payload)
            case "ntfy":
                await self._ntfy(subscriber, payload)

    async def _spool(self, subscriber: SubscriberDef, payload: dict[str, Any]) -> None:
        if subscriber.path is None:
            raise ValueError(f"subscriber {subscriber.name!r} has no path")
        line = json.dumps({**payload, "published_at": utcnow().isoformat()}, ensure_ascii=False)
        await asyncio.to_thread(_append_line, subscriber.path, line)

    async def _chat(self, subscriber: SubscriberDef, payload: dict[str, Any]) -> None:
        """One of the incoming-webhook platforms: the URL (with its token) comes from the
        environment, the message is a capped text rendering of the task document."""
        url = self._webhook_url(subscriber)
        text = alerts.render_alert(payload)
        if subscriber.kind == "mattermost":
            body: dict[str, Any] = alerts.mattermost_body(
                text, channel=subscriber.channel, username=subscriber.username
            )
        elif subscriber.kind == "slack":
            body = alerts.slack_body(text, channel=subscriber.channel, username=subscriber.username)
        elif subscriber.kind == "discord":
            body = alerts.discord_webhook_body(text, username=subscriber.username)
        else:
            body = alerts.teams_card(
                alerts.alert_title(payload, subscriber.title),
                text,
                theme_color=subscriber.theme_color,
            )
        await alerts.post_json(self._http, url, body, timeout_seconds=self._timeout)

    async def _discord_app(self, subscriber: SubscriberDef, payload: dict[str, Any]) -> None:
        """Post as a Discord bot via the fixed API base: inline as a reply when the task
        carries a Discord `origin` with a `message_id` (raw data, ADR-0020), else the rendered
        alert to the configured channel (ADR-0018)."""
        if subscriber.token_env is None:
            raise ValueError(f"subscriber {subscriber.name!r} needs a token_env")
        token = self._secret(subscriber.token_env)
        origin = _origin_of(payload)
        if origin is not None and origin.platform == "discord" and origin.message_id:
            await alerts.post_json(
                self._http,
                alerts.discord_app_url(origin.channel_id),
                alerts.discord_app_reply_body(_raw_data(payload), origin.message_id),
                timeout_seconds=self._timeout,
                headers=alerts.discord_app_headers(token),
            )
            return
        if subscriber.channel_id is None:
            raise ValueError(f"subscriber {subscriber.name!r} needs a channel_id")
        await alerts.post_json(
            self._http,
            alerts.discord_app_url(subscriber.channel_id),
            {"content": alerts.render_alert(payload)},
            timeout_seconds=self._timeout,
            headers=alerts.discord_app_headers(token),
        )

    async def _slack_app(self, subscriber: SubscriberDef, payload: dict[str, Any]) -> None:
        """Post as a Slack bot to the fixed API base: a thread reply when the task carries a
        Slack `origin`, else the raw data to the configured channel (ADR-0020)."""
        if subscriber.token_env is None:
            raise ValueError(f"subscriber {subscriber.name!r} needs a token_env")
        origin = _origin_of(payload)
        channel: str | None
        thread: str | None
        if origin is not None and origin.platform == "slack":
            channel, thread = origin.channel_id, origin.thread_id or origin.message_id
        else:
            channel, thread = subscriber.channel_id, None
        if not channel:
            raise ValueError(f"subscriber {subscriber.name!r} has no channel to post to")
        await alerts.post_json(
            self._http,
            alerts.slack_app_url(),
            alerts.slack_app_body(channel, _raw_data(payload), thread_ts=thread),
            timeout_seconds=self._timeout,
            headers=alerts.bearer_headers(self._secret(subscriber.token_env)),
        )

    async def _mattermost_app(self, subscriber: SubscriberDef, payload: dict[str, Any]) -> None:
        """Post as a Mattermost bot to the configured server: a reply (`root_id`) when the
        task carries a Mattermost `origin`, else the raw data to the configured channel."""
        if subscriber.token_env is None or subscriber.server is None:
            raise ValueError(f"subscriber {subscriber.name!r} needs a token_env and a server")
        origin = _origin_of(payload)
        channel: str | None
        root: str | None
        if origin is not None and origin.platform == "mattermost":
            channel, root = origin.channel_id, origin.message_id or origin.thread_id
        else:
            channel, root = subscriber.channel_id, None
        if not channel:
            raise ValueError(f"subscriber {subscriber.name!r} has no channel to post to")
        await alerts.post_json(
            self._http,
            alerts.mattermost_app_url(subscriber.server),
            alerts.mattermost_app_body(channel, _raw_data(payload), root_id=root),
            timeout_seconds=self._timeout,
            headers=alerts.bearer_headers(self._secret(subscriber.token_env)),
        )

    async def _teams_app(self, subscriber: SubscriberDef, payload: dict[str, Any]) -> None:
        """Post as a Teams app bot through the Bot Framework service URL in `url_env`:
        when the task carries a Teams `origin`, the activity is posted to
        `…/activities/{message_id}` so Teams shows it as an inline reply to the message the
        question came from; without an origin it goes to the configured conversation."""
        if subscriber.token_env is None:
            raise ValueError(f"subscriber {subscriber.name!r} needs a token_env")
        service_url = self._webhook_url(subscriber)
        origin = _origin_of(payload)
        conversation: str | None
        reply_to: str | None
        if origin is not None and origin.platform == "teams":
            conversation, reply_to = origin.channel_id, origin.message_id or origin.thread_id
        else:
            conversation, reply_to = subscriber.channel_id, None
        if not conversation:
            raise ValueError(f"subscriber {subscriber.name!r} has no conversation to post to")
        await alerts.post_json(
            self._http,
            alerts.teams_app_url(service_url, conversation, reply_to),
            alerts.teams_app_body(_raw_data(payload)),
            timeout_seconds=self._timeout,
            headers=alerts.bearer_headers(self._secret(subscriber.token_env)),
        )

    async def _mqtt(self, subscriber: SubscriberDef, payload: dict[str, Any]) -> None:
        if subscriber.topic is None:
            raise ValueError(f"subscriber {subscriber.name!r} has no topic")
        body = (
            alerts.task_document(payload)
            if subscriber.format == "json"
            else alerts.render_alert(payload)
        )
        names = [
            name
            for server in subscriber.servers
            for name in (server.username_env, server.password_env)
        ]
        await alerts.deliver_mqtt(
            subscriber.servers,
            topic=subscriber.topic,
            payload=body,
            qos=subscriber.qos,
            retain=subscriber.retain,
            secrets=self._secrets_for(names),
            timeout_seconds=self._timeout,
        )

    async def _ntfy(self, subscriber: SubscriberDef, payload: dict[str, Any]) -> None:
        if subscriber.server is None or subscriber.topic is None:
            raise ValueError(f"subscriber {subscriber.name!r} needs a server and a topic")
        secrets = self._secrets_for(
            (subscriber.token_env, subscriber.username_env, subscriber.password_env)
        )
        headers = alerts.ntfy_headers(
            title=alerts.alert_title(payload, subscriber.title),
            priority=subscriber.priority,
            token=secrets.get(subscriber.token_env) if subscriber.token_env else None,
            username=secrets.get(subscriber.username_env) if subscriber.username_env else None,
            password=secrets.get(subscriber.password_env) if subscriber.password_env else None,
        )
        body = (
            alerts.task_document(payload)
            if subscriber.format == "json"
            else alerts.render_alert(payload)
        )
        response = await self._http.post(
            f"{subscriber.server}/{subscriber.topic}",
            content=body,
            headers={**headers, "Content-Type": "text/plain; charset=utf-8"},
            timeout=self._timeout,
        )
        response.raise_for_status()


def _origin_of(payload: Mapping[str, Any]) -> Origin | None:
    """The task document's `origin`, when it carries a valid one (ADR-0020)."""
    raw = payload.get("origin")
    if not isinstance(raw, Mapping):
        return None
    try:
        return Origin.model_validate(dict(raw))
    except ValueError:
        return None


def _raw_data(payload: Mapping[str, Any]) -> str:
    """The raw task document as the response text: unformatted JSON for now, sanitised and
    capped like any other chat text (ADR-0020); formatting is a later change."""
    return alerts.truncate(alerts.sanitize(alerts.task_document(payload)), alerts.ALERT_TEXT_MAX)


def _append_line(path: Path, line: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(line + "\n")
