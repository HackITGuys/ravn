"""The alerting subscriber kinds (ADR-0018): schema validation, secret handling and delivery.

No test reaches the network: HTTP is mocked with respx, MQTT with a monkeypatched
`alerts.mqtt_publish` (NFR-MAINT-04).
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from ravn.core import alerts
from ravn.core.subscribers import (
    Publisher,
    SubscriberDef,
    SubscriberFileError,
    load_subscribers,
    subscriber_secret_names,
    validate_subscribers,
)

PAYLOAD: dict[str, Any] = {
    "id": "01936f2e-6b4a-7c1d-9f0a-111111111111",
    "kind": "bulk",
    "state": "finished",
    "created_at": "2026-01-01T00:00:00+00:00",
    "query_tlp": "green",
    "text": "8.8.8.8 evil.example",
    "targets": [
        {
            "id": "01936f2e-6b4a-7c1d-9f0a-222222222222",
            "value": "8.8.8.8",
            "ioc_type": "ip",
            "lookup": "ip",
            "state": "finished",
            "result_id": "01936f2e-6b4a-7c1d-9f0a-333333333333",
            "error": None,
        },
        {
            "id": "01936f2e-6b4a-7c1d-9f0a-444444444444",
            "value": "evil.example",
            "ioc_type": "domain",
            "lookup": "domain",
            "state": "failed",
            "result_id": None,
            "error": "all providers down",
        },
    ],
    "skipped": 1,
    "subscribers": ["slack"],
    "error": None,
    "counts": {"pending": 0, "running": 0, "finished": 1, "unsupported": 0, "failed": 1},
}

SECRETS = {
    "RAVN_TEST_SLACK_URL": "https://hooks.slack.com/services/T00/B00/xxx",
    "RAVN_TEST_MATTERMOST_URL": "https://mm.example.com/hooks/tok",
    "RAVN_TEST_DISCORD_URL": "https://discord.com/api/webhooks/123/tok",
    "RAVN_TEST_TEAMS_URL": "https://outlook.office.com/webhook/abc",
    "RAVN_TEST_BOT_TOKEN": "bot-token-123",
    "RAVN_TEST_NTFY_TOKEN": "tk_abc",
    "RAVN_TEST_NTFY_USER": "alice",
    "RAVN_TEST_NTFY_PASSWORD": "s3cret",
    "RAVN_TEST_MQTT_USER": "mqtt-user",
    "RAVN_TEST_MQTT_PASSWORD": "mqtt-pass",
}


def make_publisher(subscriber: SubscriberDef, http_client: httpx.AsyncClient) -> Publisher:
    return Publisher({subscriber.name: subscriber}, http_client, secrets=SECRETS)


# --- loading and validation -------------------------------------------------------------


def test_alert_subscribers_load_and_validate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name, value in SECRETS.items():
        monkeypatch.setenv(name, value)
    path = tmp_path / "subscribers.yaml"
    path.write_text(
        "subscribers:\n"
        "  - {name: slack, kind: slack, url_env: RAVN_TEST_SLACK_URL, channel: '#alerts'}\n"
        "  - {name: mm, kind: mattermost, url_env: RAVN_TEST_MATTERMOST_URL}\n"
        "  - {name: dc, kind: discord, url_env: RAVN_TEST_DISCORD_URL}\n"
        "  - {name: teams, kind: teams, url_env: RAVN_TEST_TEAMS_URL, theme_color: FF0000}\n"
        "  - {name: bot, kind: discord_app, token_env: RAVN_TEST_BOT_TOKEN,"
        " channel_id: '123456789012345678'}\n"
        "  - name: mqtt\n"
        "    kind: mqtt\n"
        "    topic: ravn/alerts\n"
        "    qos: 1\n"
        "    format: json\n"
        "    servers:\n"
        "      - {host: mqtt.example.com, username_env: RAVN_TEST_MQTT_USER,"
        " password_env: RAVN_TEST_MQTT_PASSWORD}\n"
        "      - {host: 10.0.0.8, port: 1883, tls: false}\n"
        "  - {name: ntfy, kind: ntfy, server: 'https://ntfy.example.com', topic: ravn-alerts,"
        " username_env: RAVN_TEST_NTFY_USER, password_env: RAVN_TEST_NTFY_PASSWORD}\n"
        "  - {name: ntfy2, kind: ntfy, server: 'https://ntfy.example.com', topic: other,"
        " token_env: RAVN_TEST_NTFY_TOKEN, priority: high}\n",
        encoding="utf-8",
    )
    subscribers = load_subscribers(path)
    assert set(subscribers) == {"slack", "mm", "dc", "teams", "bot", "mqtt", "ntfy", "ntfy2"}
    assert validate_subscribers(subscribers) == []
    assert subscriber_secret_names(subscribers) == sorted(SECRETS)


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        # a chat webhook URL must come from the environment, not the file
        (
            "subscribers:\n  - {name: s, kind: slack, url: 'https://hooks.slack.com/x'}\n",
            "does not take url",
        ),
        # missing env var: the message names the variable, never a value
        (
            "subscribers:\n  - {name: s, kind: slack, url_env: RAVN_TEST_MISSING}\n",
            "RAVN_TEST_MISSING (url_env) is not set",
        ),
        # the resolved webhook URL must be https
        (
            "subscribers:\n  - {name: s, kind: discord, url_env: RAVN_TEST_PLAIN_URL}\n",
            "must start with https://",
        ),
        (
            "subscribers:\n  - {name: w, kind: webhook, url: 'https://a.example.com',"
            " url_env: RAVN_TEST_SLACK_URL}\n",
            "either url or url_env",
        ),
        (
            "subscribers:\n  - {name: b, kind: discord_app, token_env: RAVN_TEST_BOT_TOKEN,"
            " channel_id: 'not-a-snowflake'}\n",
            "snowflake",
        ),
        (
            "subscribers:\n  - {name: b, kind: discord_app, token_env: RAVN_TEST_BOT_TOKEN}\n",
            "needs a channel_id",
        ),
        (
            "subscribers:\n  - {name: t, kind: teams, url_env: RAVN_TEST_TEAMS_URL,"
            " theme_color: red}\n",
            "six hex digits",
        ),
        ("subscribers:\n  - {name: m, kind: mqtt, topic: ravn/alerts}\n", "at least one server"),
        (
            "subscribers:\n  - {name: m, kind: mqtt, servers: [{host: mqtt.example.com}]}\n",
            "needs a topic",
        ),
        (
            "subscribers:\n  - {name: m, kind: mqtt, topic: 'a/#', servers: [{host: h}]}\n",
            "without +, #",
        ),
        (
            "subscribers:\n  - {name: n, kind: ntfy, server: 'http://ntfy.example.com',"
            " topic: t}\n",
            "must start with https://",
        ),
        (
            "subscribers:\n  - {name: n, kind: ntfy, server: 'https://n.example.com', topic: t,"
            " token_env: RAVN_TEST_NTFY_TOKEN, password_env: RAVN_TEST_NTFY_PASSWORD}\n",
            "not both",
        ),
        (
            "subscribers:\n  - {name: n, kind: ntfy, server: 'https://n.example.com', topic: t,"
            " password_env: RAVN_TEST_NTFY_PASSWORD}\n",
            "needs a username_env",
        ),
        (
            "subscribers:\n  - {name: n, kind: ntfy, server: 'https://n.example.com', topic: t,"
            " priority: urgent}\n",
            "priority",
        ),
        (
            "subscribers:\n  - {name: a, kind: log, url_env: RAVN_TEST_SLACK_URL}\n",
            "does not take url_env",
        ),
        (
            "subscribers:\n  - {name: s, kind: slack, url_env: 'not a name!'}\n",
            "not a valid variable name",
        ),
    ],
)
def test_invalid_alert_subscriber_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    content: str,
    expected: str,
) -> None:
    for name, value in SECRETS.items():
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("RAVN_TEST_PLAIN_URL", "http://hooks.slack.com/services/x")
    path = tmp_path / "subscribers.yaml"
    path.write_text(content, encoding="utf-8")
    try:
        problems = validate_subscribers(load_subscribers(path))
    except SubscriberFileError:
        pytest.fail("rejected while parsing, expected a validation problem")
    assert any(expected in problem for problem in problems), problems


def test_ntfy_without_any_credential_is_valid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "subscribers.yaml"
    path.write_text(
        "subscribers:\n"
        "  - {name: n, kind: ntfy, server: 'https://ntfy.example.com', topic: open}\n",
        encoding="utf-8",
    )
    subscribers = load_subscribers(path)
    assert validate_subscribers(subscribers) == []
    assert subscriber_secret_names(subscribers) == []


# --- rendering ---------------------------------------------------------------------------


def test_render_alert_names_the_task_and_caps_the_text() -> None:
    text = alerts.render_alert(PAYLOAD)
    assert "Ravn task 01936f2e-6b4a-7c1d-9f0a-111111111111: finished" in text
    assert "8.8.8.8 [ip] finished" in text
    assert "evil.example [domain] failed error=all providers down" in text
    assert "skipped: 1" in text
    assert "targets: 2 (finished 1, failed 1)" in text

    hostile = {**PAYLOAD, "text": "x" * 10_000 + "\x00\x07bad"}
    capped = alerts.render_alert(hostile)
    assert len(capped) <= alerts.ALERT_TEXT_MAX
    assert "\x00" not in capped and "\x07" not in capped


def test_alert_title_default_and_override() -> None:
    assert alerts.alert_title(PAYLOAD, None) == (
        "Ravn task 01936f2e-6b4a-7c1d-9f0a-111111111111 finished"
    )
    assert alerts.alert_title(PAYLOAD, "Ravn alert") == "Ravn alert"


# --- delivery over HTTP (respx) ----------------------------------------------------------


@respx.mock
async def test_slack_posts_text_to_the_env_url(http_client: httpx.AsyncClient) -> None:
    route = respx.post(SECRETS["RAVN_TEST_SLACK_URL"]).mock(return_value=httpx.Response(200))
    subscriber = SubscriberDef(
        name="slack", kind="slack", url_env="RAVN_TEST_SLACK_URL", channel="#alerts"
    )
    assert await make_publisher(subscriber, http_client).publish(PAYLOAD, ["slack"]) == []
    assert route.called
    body = json.loads(route.calls.last.request.content)
    assert body["channel"] == "#alerts"
    assert "8.8.8.8 [ip] finished" in body["text"]
    assert len(body["text"]) <= alerts.ALERT_TEXT_MAX


@respx.mock
async def test_mattermost_body(http_client: httpx.AsyncClient) -> None:
    route = respx.post(SECRETS["RAVN_TEST_MATTERMOST_URL"]).mock(return_value=httpx.Response(200))
    subscriber = SubscriberDef(
        name="mm", kind="mattermost", url_env="RAVN_TEST_MATTERMOST_URL", username="ravn"
    )
    assert await make_publisher(subscriber, http_client).publish(PAYLOAD, ["mm"]) == []
    body = json.loads(route.calls.last.request.content)
    assert body["username"] == "ravn"
    assert "text" in body and "content" not in body


@respx.mock
async def test_discord_webhook_posts_content(http_client: httpx.AsyncClient) -> None:
    route = respx.post(SECRETS["RAVN_TEST_DISCORD_URL"]).mock(return_value=httpx.Response(204))
    subscriber = SubscriberDef(name="dc", kind="discord", url_env="RAVN_TEST_DISCORD_URL")
    assert await make_publisher(subscriber, http_client).publish(PAYLOAD, ["dc"]) == []
    body = json.loads(route.calls.last.request.content)
    assert body["content"].startswith("Ravn task")
    assert len(body["content"]) <= 2000


@respx.mock
async def test_teams_posts_a_message_card(http_client: httpx.AsyncClient) -> None:
    route = respx.post(SECRETS["RAVN_TEST_TEAMS_URL"]).mock(return_value=httpx.Response(200))
    subscriber = SubscriberDef(
        name="teams", kind="teams", url_env="RAVN_TEST_TEAMS_URL", theme_color="FF0000"
    )
    assert await make_publisher(subscriber, http_client).publish(PAYLOAD, ["teams"]) == []
    body = json.loads(route.calls.last.request.content)
    assert body["@type"] == "MessageCard"
    assert body["themeColor"] == "FF0000"
    assert body["sections"][0]["text"].startswith("Ravn task")


@respx.mock
async def test_discord_app_posts_as_a_bot_to_the_fixed_api_base(
    http_client: httpx.AsyncClient,
) -> None:
    route = respx.post("https://discord.com/api/v10/channels/123456789012345678/messages").mock(
        return_value=httpx.Response(200, json={"id": "1"})
    )
    subscriber = SubscriberDef(
        name="bot",
        kind="discord_app",
        token_env="RAVN_TEST_BOT_TOKEN",
        channel_id="123456789012345678",
    )
    assert await make_publisher(subscriber, http_client).publish(PAYLOAD, ["bot"]) == []
    request = route.calls.last.request
    assert request.headers["Authorization"] == "Bot bot-token-123"
    body = json.loads(request.content)
    assert body["content"].startswith("Ravn task")


@respx.mock
async def test_ntfy_with_basic_auth(http_client: httpx.AsyncClient) -> None:
    route = respx.post("https://ntfy.example.com/ravn-alerts").mock(
        return_value=httpx.Response(200, json={"id": "x"})
    )
    subscriber = SubscriberDef(
        name="ntfy",
        kind="ntfy",
        server="https://ntfy.example.com",
        topic="ravn-alerts",
        username_env="RAVN_TEST_NTFY_USER",
        password_env="RAVN_TEST_NTFY_PASSWORD",
        priority="high",
    )
    assert await make_publisher(subscriber, http_client).publish(PAYLOAD, ["ntfy"]) == []
    request = route.calls.last.request
    expected = base64.b64encode(b"alice:s3cret").decode()
    assert request.headers["Authorization"] == f"Basic {expected}"
    assert request.headers["Priority"] == "high"
    assert request.headers["Title"].startswith("Ravn task")
    assert request.content.decode().startswith("Ravn task")


@respx.mock
async def test_ntfy_with_token_and_without_credentials(http_client: httpx.AsyncClient) -> None:
    route = respx.post("https://ntfy.example.com/open").mock(return_value=httpx.Response(200))
    with_token = SubscriberDef(
        name="n1",
        kind="ntfy",
        server="https://ntfy.example.com",
        topic="open",
        token_env="RAVN_TEST_NTFY_TOKEN",
        format="json",
    )
    assert await make_publisher(with_token, http_client).publish(PAYLOAD, ["n1"]) == []
    request = route.calls.last.request
    assert request.headers["Authorization"] == "Bearer tk_abc"
    assert json.loads(request.content)["id"] == PAYLOAD["id"]  # format: json

    anonymous = SubscriberDef(
        name="n2", kind="ntfy", server="https://ntfy.example.com", topic="open"
    )
    assert await make_publisher(anonymous, http_client).publish(PAYLOAD, ["n2"]) == []
    assert "Authorization" not in route.calls.last.request.headers


@respx.mock
async def test_webhook_with_url_env_and_a_failure_is_swallowed(
    http_client: httpx.AsyncClient,
) -> None:
    route = respx.post("https://partner.example.com/hook").mock(return_value=httpx.Response(204))
    monkeypatch_secrets = {"RAVN_TEST_HOOK": "https://partner.example.com/hook"}
    subscriber = SubscriberDef(name="p", kind="webhook", url_env="RAVN_TEST_HOOK")
    publisher = Publisher({"p": subscriber}, http_client, secrets=monkeypatch_secrets)
    assert await publisher.publish(PAYLOAD, ["p"]) == []
    assert json.loads(route.calls.last.request.content)["id"] == PAYLOAD["id"]

    respx.post("https://partner.example.com/hook").mock(return_value=httpx.Response(500))
    assert await publisher.publish(PAYLOAD, ["p"]) == ["p"]


@respx.mock
async def test_a_secret_is_never_in_an_error_or_a_log_message(
    http_client: httpx.AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    respx.post(SECRETS["RAVN_TEST_SLACK_URL"]).mock(return_value=httpx.Response(500))
    subscriber = SubscriberDef(name="slack", kind="slack", url_env="RAVN_TEST_SLACK_URL")
    with caplog.at_level("WARNING"):
        failed = await make_publisher(subscriber, http_client).publish(PAYLOAD, ["slack"])
        assert failed == ["slack"]
    assert SECRETS["RAVN_TEST_SLACK_URL"] not in caplog.text


# --- MQTT ---------------------------------------------------------------------------------


async def test_mqtt_publishes_to_every_server(
    http_client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[dict[str, Any]] = []

    def fake_publish(host: str, port: int, **kwargs: Any) -> None:
        calls.append({"host": host, "port": port, **kwargs})

    monkeypatch.setattr(alerts, "mqtt_publish", fake_publish)
    subscriber = SubscriberDef(
        name="mqtt",
        kind="mqtt",
        topic="ravn/alerts",
        qos=1,
        format="json",
        servers=[
            alerts.MqttServer(
                host="mqtt.example.com",
                username_env="RAVN_TEST_MQTT_USER",
                password_env="RAVN_TEST_MQTT_PASSWORD",
            ),
            alerts.MqttServer(host="10.0.0.8", port=1883, tls=False),
        ],
    )
    assert await make_publisher(subscriber, http_client).publish(PAYLOAD, ["mqtt"]) == []
    assert [call["host"] for call in calls] == ["mqtt.example.com", "10.0.0.8"]
    assert calls[0]["username"] == "mqtt-user" and calls[0]["password"] == "mqtt-pass"
    assert calls[1]["username"] is None and calls[1]["tls"] is False
    assert all(call["qos"] == 1 and call["topic"] == "ravn/alerts" for call in calls)
    assert json.loads(calls[0]["payload"])["id"] == PAYLOAD["id"]


async def test_mqtt_one_server_down_still_reaches_the_other_and_counts_as_failed(
    http_client: httpx.AsyncClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []

    def fake_publish(host: str, port: int, **kwargs: Any) -> None:
        calls.append(host)
        if host == "down.example.com":
            raise alerts.MqttError("no CONNACK")

    monkeypatch.setattr(alerts, "mqtt_publish", fake_publish)
    subscriber = SubscriberDef(
        name="mqtt",
        kind="mqtt",
        topic="ravn/alerts",
        servers=[
            alerts.MqttServer(host="down.example.com"),
            alerts.MqttServer(host="up.example.com"),
        ],
    )
    failed = await make_publisher(subscriber, http_client).publish(PAYLOAD, ["mqtt"])
    assert calls == ["down.example.com", "up.example.com"]
    assert failed == ["mqtt"]


# --- response subscribers (app bots, ADR-0020) ------------------------------------------

APP_SECRETS = {
    "RAVN_TEST_SLACK_BOT_TOKEN": "xoxb-slack-token",
    "RAVN_TEST_MATTERMOST_BOT_TOKEN": "mm-bot-token",
    "RAVN_TEST_MATTERMOST_SERVER": "https://mm.example.com",
    "RAVN_TEST_TEAMS_SERVICE_URL": "https://smba.trafficmanager.net/apis",
    "RAVN_TEST_TEAMS_BOT_TOKEN": "teams-bot-token",
}

ORIGIN_PAYLOAD: dict[str, Any] = {
    **PAYLOAD,
    "origin": {
        "platform": "teams",
        "channel_id": "19:conversation@thread.tacv2",
        "message_id": "1370000000000",
        "thread_id": "1369999999999",
    },
}


def test_app_subscribers_load_and_validate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name, value in {**SECRETS, **APP_SECRETS}.items():
        monkeypatch.setenv(name, value)
    path = tmp_path / "subscribers.yaml"
    path.write_text(
        "subscribers:\n"
        "  - {name: slackbot, kind: slack_app, token_env: RAVN_TEST_SLACK_BOT_TOKEN}\n"
        "  - {name: mmbot, kind: mattermost_app, token_env: RAVN_TEST_MATTERMOST_BOT_TOKEN,"
        " server: 'https://mm.example.com'}\n"
        "  - {name: teamsbot, kind: teams_app, url_env: RAVN_TEST_TEAMS_SERVICE_URL,"
        " token_env: RAVN_TEST_TEAMS_BOT_TOKEN, channel_id: '19:default@thread.tacv2'}\n",
        encoding="utf-8",
    )
    subscribers = load_subscribers(path)
    assert validate_subscribers(subscribers) == []
    assert "RAVN_TEST_SLACK_BOT_TOKEN" in subscriber_secret_names(subscribers)


@pytest.mark.parametrize(
    ("content", "expected"),
    [
        ("  - {name: b, kind: slack_app}\n", "needs a token_env"),
        ("  - {name: b, kind: slack_app, token_env: RAVN_TEST_MISSING}\n", "is not set"),
        (
            "  - {name: b, kind: mattermost_app, token_env: RAVN_TEST_MATTERMOST_BOT_TOKEN}\n",
            "a mattermost_app needs a server",
        ),
        (
            "  - {name: b, kind: mattermost_app, token_env: RAVN_TEST_MATTERMOST_BOT_TOKEN,"
            " server: 'http://mm.example.com'}\n",
            "must start with https://",
        ),
        (
            "  - {name: b, kind: teams_app, token_env: RAVN_TEST_TEAMS_BOT_TOKEN}\n",
            "a teams_app needs a url_env",
        ),
        (
            "  - {name: b, kind: teams_app, url_env: RAVN_TEST_TEAMS_SERVICE_URL,"
            " token_env: RAVN_TEST_TEAMS_BOT_TOKEN, path: /x}\n",
            "does not take path",
        ),
    ],
)
def test_invalid_app_subscribers(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    content: str,
    expected: str,
) -> None:
    for name, value in {**SECRETS, **APP_SECRETS}.items():
        monkeypatch.setenv(name, value)
    path = tmp_path / "subscribers.yaml"
    path.write_text("subscribers:\n" + content, encoding="utf-8")
    problems = validate_subscribers(load_subscribers(path))
    assert any(expected in problem for problem in problems), problems


@respx.mock
async def test_slack_app_replies_in_the_origin_thread_with_raw_data(
    http_client: httpx.AsyncClient,
) -> None:
    route = respx.post("https://slack.com/api/chat.postMessage").mock(
        return_value=httpx.Response(200, json={"ok": True})
    )
    payload = {
        **PAYLOAD,
        "origin": {"platform": "slack", "channel_id": "C0123ABC", "message_id": "1700.5"},
    }
    subscriber = SubscriberDef(
        name="slackbot", kind="slack_app", token_env="RAVN_TEST_SLACK_BOT_TOKEN"
    )
    publisher = Publisher({"slackbot": subscriber}, http_client, secrets={**SECRETS, **APP_SECRETS})
    assert await publisher.publish(payload, ["slackbot"]) == []
    request = route.calls.last.request
    assert request.headers["Authorization"] == "Bearer xoxb-slack-token"
    body = json.loads(request.content)
    assert body["channel"] == "C0123ABC"
    assert body["thread_ts"] == "1700.5"  # answered inline, as a reply
    assert json.loads(body["text"])["id"] == PAYLOAD["id"]  # raw data, not a rendering


@respx.mock
async def test_slack_app_without_origin_posts_to_the_configured_channel(
    http_client: httpx.AsyncClient,
) -> None:
    route = respx.post("https://slack.com/api/chat.postMessage").mock(
        return_value=httpx.Response(200, json={"ok": True})
    )
    subscriber = SubscriberDef(
        name="slackbot",
        kind="slack_app",
        token_env="RAVN_TEST_SLACK_BOT_TOKEN",
        channel_id="CDEFAULT",
    )
    publisher = Publisher({"slackbot": subscriber}, http_client, secrets={**SECRETS, **APP_SECRETS})
    # An origin for another platform does not redirect the answer.
    assert await publisher.publish(ORIGIN_PAYLOAD, ["slackbot"]) == []
    body = json.loads(route.calls.last.request.content)
    assert body["channel"] == "CDEFAULT" and "thread_ts" not in body


@respx.mock
async def test_mattermost_app_replies_with_root_id(http_client: httpx.AsyncClient) -> None:
    route = respx.post("https://mm.example.com/api/v4/posts").mock(
        return_value=httpx.Response(200, json={"id": "post1"})
    )
    payload = {
        **PAYLOAD,
        "origin": {"platform": "mattermost", "channel_id": "chan1", "message_id": "root9"},
    }
    subscriber = SubscriberDef(
        name="mmbot",
        kind="mattermost_app",
        token_env="RAVN_TEST_MATTERMOST_BOT_TOKEN",
        server="https://mm.example.com",
    )
    publisher = Publisher({"mmbot": subscriber}, http_client, secrets={**SECRETS, **APP_SECRETS})
    assert await publisher.publish(payload, ["mmbot"]) == []
    request = route.calls.last.request
    assert request.headers["Authorization"] == "Bearer mm-bot-token"
    body = json.loads(request.content)
    assert body["channel_id"] == "chan1" and body["root_id"] == "root9"
    assert json.loads(body["message"])["state"] == "finished"


@respx.mock
async def test_teams_app_answers_inline_as_a_reply_to_the_message(
    http_client: httpx.AsyncClient,
) -> None:
    """ADR-0020: the Teams app bot posts to .../activities/{message_id}, so the answer shows
    as a response to the message the question came from."""
    route = respx.post(
        "https://smba.trafficmanager.net/apis/v3/conversations/19:conversation@thread.tacv2"
        "/activities/1370000000000"
    ).mock(return_value=httpx.Response(200, json={"id": "act1"}))
    subscriber = SubscriberDef(
        name="teamsbot",
        kind="teams_app",
        url_env="RAVN_TEST_TEAMS_SERVICE_URL",
        token_env="RAVN_TEST_TEAMS_BOT_TOKEN",
    )
    publisher = Publisher({"teamsbot": subscriber}, http_client, secrets={**SECRETS, **APP_SECRETS})
    assert await publisher.publish(ORIGIN_PAYLOAD, ["teamsbot"]) == []
    request = route.calls.last.request
    assert request.headers["Authorization"] == "Bearer teams-bot-token"
    body = json.loads(request.content)
    assert body["type"] == "message"
    assert json.loads(body["text"])["id"] == PAYLOAD["id"]  # raw data for now


@respx.mock
async def test_teams_app_without_origin_posts_to_the_configured_conversation(
    http_client: httpx.AsyncClient,
) -> None:
    route = respx.post(
        "https://smba.trafficmanager.net/apis/v3/conversations/19:default@thread.tacv2/activities"
    ).mock(return_value=httpx.Response(200, json={"id": "act2"}))
    subscriber = SubscriberDef(
        name="teamsbot",
        kind="teams_app",
        url_env="RAVN_TEST_TEAMS_SERVICE_URL",
        token_env="RAVN_TEST_TEAMS_BOT_TOKEN",
        channel_id="19:default@thread.tacv2",
    )
    publisher = Publisher({"teamsbot": subscriber}, http_client, secrets={**SECRETS, **APP_SECRETS})
    assert await publisher.publish(PAYLOAD, ["teamsbot"]) == []  # no origin in the payload
    assert route.called


@respx.mock
async def test_discord_app_replies_inline_when_the_task_has_a_discord_origin(
    http_client: httpx.AsyncClient,
) -> None:
    route = respx.post("https://discord.com/api/v10/channels/999888777666555444/messages").mock(
        return_value=httpx.Response(200, json={"id": "1"})
    )
    payload = {
        **PAYLOAD,
        "origin": {"platform": "discord", "channel_id": "999888777666555444", "message_id": "42"},
    }
    subscriber = SubscriberDef(
        name="bot",
        kind="discord_app",
        token_env="RAVN_TEST_BOT_TOKEN",
        channel_id="123456789012345678",
    )
    publisher = Publisher({"bot": subscriber}, http_client, secrets=SECRETS)
    assert await publisher.publish(payload, ["bot"]) == []
    request = route.calls.last.request
    assert request.headers["Authorization"] == "Bot bot-token-123"
    body = json.loads(request.content)
    # Inline reply via message_reference, not the configured channel.
    assert body["message_reference"] == {"message_id": "42"}
    assert json.loads(body["content"])["id"] == PAYLOAD["id"]  # raw data
