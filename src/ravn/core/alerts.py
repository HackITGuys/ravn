"""Standardised alerting payloads and delivery for the chat, MQTT and NTFY subscriber kinds.

Every destination is operator configuration: the chat webhook URLs and every credential are
referenced in `subscribers.yaml` by *environment variable name* and resolved through
`ravn.util.read_secret` (environment first, then `/run/secrets`), so no secret ever sits in
a readable config file (NFR-SEC-01). The only outbound hosts are the ones resolved from those
variables or fixed constants such as the Discord API base (NFR-SEC-02).

The task document is untrusted where it echoes the request text, so the chat rendering is
sanitised and length-capped before it is sent anywhere (NFR-SEC-03).
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import threading
from collections.abc import Mapping
from typing import Any
from uuid import uuid4

import httpx
import paho.mqtt.client as mqtt
from paho.mqtt.client import MQTTMessageInfo
from paho.mqtt.enums import CallbackAPIVersion
from pydantic import BaseModel, ConfigDict, Field

from ravn.logging import get_logger

log = get_logger(__name__)


class MqttServer(BaseModel):
    """One MQTT broker an `mqtt` subscriber publishes to. Credentials are env var names."""

    model_config = ConfigDict(extra="forbid")

    host: str = Field(min_length=1, max_length=253)
    port: int = Field(default=8883, ge=1, le=65535)
    tls: bool = True
    """TLS is on by default (NFR-SEC-05); set `tls: false` only for a local broker on 1883."""
    username_env: str | None = None
    password_env: str | None = None


DISCORD_API_BASE = "https://discord.com/api/v10"
"""The one host the `discord_app` kind talks to; the channel id comes from configuration."""

SLACK_API_BASE = "https://slack.com/api"
"""The one host the `slack_app` kind talks to; the channel comes from the origin or config."""

ALERT_TEXT_MAX = 1900
"""Cap for the rendered alert text. Discord refuses message content over 2000 chars, so every
chat sink shares this cap and no alert is cut off at the platform."""

VALUE_MAX = 256
"""Cap for one IoC value or error inside the rendered text."""

MQTT_TIMEOUT_SECONDS = 10.0
MQTT_KEEPALIVE_SECONDS = 30

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class MqttError(RuntimeError):
    """One MQTT server refused or did not acknowledge the publish."""


def sanitize(text: str) -> str:
    """Drop control characters (except newline and tab) from untrusted text."""
    return _CONTROL_CHARS.sub("", text)


def truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def render_alert(payload: Mapping[str, Any], *, max_chars: int = ALERT_TEXT_MAX) -> str:
    """The task document as a short, capped, plain-text alert for a chat platform."""
    task_id = sanitize(str(payload.get("id") or ""))
    state = sanitize(str(payload.get("state") or ""))
    lines = [f"Ravn task {task_id}: {state}"]
    text = sanitize(str(payload.get("text") or ""))
    if text:
        lines.append(f"text: {truncate(text, 500)}")
    targets = payload.get("targets") or []
    counts = payload.get("counts") or {}
    summary = ", ".join(f"{key} {value}" for key, value in counts.items() if value) or "none"
    lines.append(f"targets: {len(targets)} ({summary})")
    for target in targets:
        if not isinstance(target, Mapping):
            continue
        value = truncate(sanitize(str(target.get("value") or "")), VALUE_MAX)
        ioc_type = sanitize(str(target.get("ioc_type") or ""))
        line = f"- {value} [{ioc_type}] {target.get('state') or ''}"
        if target.get("result_id"):
            line += f" result={target['result_id']}"
        if target.get("error"):
            line += f" error={truncate(sanitize(str(target['error'])), 200)}"
        lines.append(line)
    skipped = payload.get("skipped") or 0
    if skipped:
        lines.append(f"skipped: {skipped}")
    if payload.get("error"):
        lines.append(f"error: {truncate(sanitize(str(payload['error'])), 200)}")
    return truncate("\n".join(lines), max_chars)


def alert_title(payload: Mapping[str, Any], override: str | None) -> str:
    if override:
        return truncate(sanitize(override), 200)
    return f"Ravn task {payload.get('id') or ''} {payload.get('state') or ''}".strip()


def mattermost_body(text: str, *, channel: str | None, username: str | None) -> dict[str, Any]:
    body: dict[str, Any] = {"text": text}
    if channel:
        body["channel"] = channel
    if username:
        body["username"] = username
    return body


def slack_body(text: str, *, channel: str | None, username: str | None) -> dict[str, Any]:
    body: dict[str, Any] = {"text": text}
    if channel:
        body["channel"] = channel
    if username:
        body["username"] = username
    return body


def discord_webhook_body(text: str, *, username: str | None) -> dict[str, Any]:
    body: dict[str, Any] = {"content": text}
    if username:
        body["username"] = username
    return body


def teams_card(title: str, text: str, *, theme_color: str | None) -> dict[str, Any]:
    """The legacy MessageCard the Teams incoming-webhook (Office 365 connector) accepts."""
    return {
        "@type": "MessageCard",
        "@context": "http://schema.org/extensions",
        "themeColor": theme_color or "0072C6",
        "summary": title,
        "sections": [{"activityTitle": title, "text": text, "markdown": True}],
    }


def discord_app_url(channel_id: str) -> str:
    return f"{DISCORD_API_BASE}/channels/{channel_id}/messages"


def discord_app_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bot {token}"}


def discord_app_reply_body(content: str, message_id: str) -> dict[str, Any]:
    """A bot message that answers `message_id` inline, via Discord's message reference."""
    return {"content": content, "message_reference": {"message_id": message_id}}


def bearer_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def slack_app_url() -> str:
    """The fixed Slack Web API host the `slack_app` kind posts to (NFR-SEC-02)."""
    return f"{SLACK_API_BASE}/chat.postMessage"


def slack_app_body(channel: str, text: str, *, thread_ts: str | None = None) -> dict[str, Any]:
    """A `chat.postMessage` body; `thread_ts` makes the answer a reply inside that thread."""
    body: dict[str, Any] = {"channel": channel, "text": text}
    if thread_ts:
        body["thread_ts"] = thread_ts
    return body


def mattermost_app_url(server: str) -> str:
    """The posts endpoint of the configured Mattermost server (self-hosted, https only)."""
    return f"{server}/api/v4/posts"


def mattermost_app_body(
    channel_id: str, message: str, *, root_id: str | None = None
) -> dict[str, Any]:
    """A post body; `root_id` makes the answer a reply to that message."""
    body: dict[str, Any] = {"channel_id": channel_id, "message": message}
    if root_id:
        body["root_id"] = root_id
    return body


def teams_app_url(service_url: str, conversation_id: str, reply_to_id: str | None = None) -> str:
    """The Bot Framework activity endpoint: posting to `…/activities/{reply_to_id}` answers
    that activity inline in the conversation (a Teams "app bot" reply, ADR-0020)."""
    base = f"{service_url.rstrip('/')}/v3/conversations/{conversation_id}/activities"
    return f"{base}/{reply_to_id}" if reply_to_id else base


def teams_app_body(text: str) -> dict[str, Any]:
    """A Bot Framework `message` activity carrying the raw data as its text."""
    return {"type": "message", "text": text}


def ntfy_headers(
    *,
    title: str,
    priority: str | None,
    token: str | None,
    username: str | None,
    password: str | None,
) -> dict[str, str]:
    headers = {"Title": title}
    if priority:
        headers["Priority"] = priority
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    elif username is not None or password is not None:
        credentials = base64.b64encode(f"{username or ''}:{password or ''}".encode()).decode()
        headers["Authorization"] = f"Basic {credentials}"
    return headers


async def post_json(
    http: httpx.AsyncClient,
    url: str,
    body: Mapping[str, Any],
    *,
    timeout_seconds: float,
    headers: Mapping[str, str] | None = None,
) -> None:
    """One POST to an operator-configured https URL; raises on a non-2xx answer."""
    response = await http.post(
        url, json=dict(body), headers=dict(headers or {}), timeout=timeout_seconds
    )
    response.raise_for_status()


def mqtt_publish(
    host: str,
    port: int,
    *,
    tls: bool,
    topic: str,
    payload: str,
    qos: int,
    retain: bool,
    username: str | None,
    password: str | None,
    timeout: float = MQTT_TIMEOUT_SECONDS,
) -> None:
    """One blocking MQTT 3.1.1 publish to one server. Runs inside `asyncio.to_thread`:
    paho is a synchronous SDK and must never block the event loop."""
    client = mqtt.Client(CallbackAPIVersion.VERSION2, client_id=f"ravn-{uuid4().hex[:12]}")
    if username is not None or password is not None:
        client.username_pw_set(username, password)
    if tls:
        client.tls_set()
    connected = threading.Event()
    failure: list[str] = []

    def on_connect(
        _client: mqtt.Client,
        _userdata: Any,
        _flags: Any,
        reason_code: Any,
        _properties: Any,
    ) -> None:
        if reason_code.is_failure:
            failure.append(f"broker refused the connection: {reason_code}")
        connected.set()

    def on_connect_fail(_client: mqtt.Client, _userdata: Any) -> None:
        failure.append("connect failed")
        connected.set()

    client.on_connect = on_connect
    client.on_connect_fail = on_connect_fail
    client.connect_async(host, port, keepalive=MQTT_KEEPALIVE_SECONDS)
    client.loop_start()
    try:
        if not connected.wait(timeout):
            raise MqttError(f"{host}:{port}: no CONNACK within {timeout}s")
        if failure:
            raise MqttError(f"{host}:{port}: {failure[0]}")
        info: MQTTMessageInfo = client.publish(topic, payload, qos=qos, retain=retain)
        if info.rc != mqtt.MQTT_ERR_SUCCESS:
            raise MqttError(f"{host}:{port}: publish refused: {mqtt.error_string(info.rc)}")
        if qos > 0:
            try:
                info.wait_for_publish(timeout)
            except (RuntimeError, ValueError) as exc:
                raise MqttError(f"{host}:{port}: {exc}") from exc
            if not info.is_published():
                raise MqttError(f"{host}:{port}: no acknowledgement within {timeout}s")
    finally:
        client.disconnect()
        client.loop_stop()


async def deliver_mqtt(
    servers: list[MqttServer],
    *,
    topic: str,
    payload: str,
    qos: int,
    retain: bool,
    secrets: Mapping[str, str],
    timeout_seconds: float = MQTT_TIMEOUT_SECONDS,
) -> None:
    """Publish to every configured MQTT server. One server down does not stop the others;
    if any of them failed, the sink as a whole counts as failed."""
    failures: list[str] = []
    for server in servers:
        try:
            await asyncio.to_thread(
                mqtt_publish,
                server.host,
                server.port,
                tls=server.tls,
                topic=topic,
                payload=payload,
                qos=qos,
                retain=retain,
                username=secrets.get(server.username_env) if server.username_env else None,
                password=secrets.get(server.password_env) if server.password_env else None,
                timeout=timeout_seconds,
            )
        except Exception as exc:
            failures.append(f"{server.host}:{server.port}")
            log.warning(
                "mqtt publish failed",
                extra={"host": server.host, "port": server.port, "topic": topic},
                exc_info=exc,
            )
    if failures:
        raise MqttError("no acknowledgement from: " + ", ".join(failures))


def task_document(payload: Mapping[str, Any]) -> str:
    """The full task document as JSON, for the sinks that carry it verbatim (mqtt, ntfy)."""
    return json.dumps(payload, ensure_ascii=False)
