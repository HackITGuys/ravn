# ADR-0018: Alerting subscribers — chat webhooks, Discord app, MQTT and NTFY sinks with secrets in the environment

- **Status:** Accepted
- **Date:** 2026-12-15
- **Depends on:** [ADR-0010](0010-async-tasks-and-subscribers.md) (subscribers are configured sinks), [ADR-0003](0003-sdk-policy.md) (the one new dependency)
- **Does not change:** [ADR-0006](0006-open-access.md), [ADR-0008](0008-remove-chat-interfaces.md) (that removed chat *interfaces*, i.e. inbound commands; these are outbound notifications, the subscriber mechanism of ADR-0010)

## Context

ADR-0010 gave finished tasks three sink kinds: `log`, `spool` and a generic `webhook`. Operators
need alerts in the places their teams already watch: Mattermost, Slack, Discord and Microsoft
Teams, a Discord bot ("app") that posts to a channel it can access, a set of MQTT brokers, and
an NTFY topic. Two constraints shape the design. First, NFR-SEC-01: secrets (webhook URLs
embed their token, bot tokens, MQTT and NTFY passwords) must come from the environment or
`/run/secrets`, not from a readable config file. Second, NFR-SEC-02: Ravn never fetches an
address a caller or a request chose — every destination remains operator configuration, and the
Discord app talks only to the fixed Discord API base.

The old Discord bot interface was removed by ADR-0008; nothing here reintroduces an inbound
interface or a chat adapter, only outbound publication through the existing subscriber fan-out.

## Decision

1. **New subscriber kinds** in `config/subscribers.yaml`: `mattermost`, `slack`, `discord`,
   `teams` (platform incoming webhooks), `discord_app` (bot token + channel id), `mqtt` (one
   topic, a list of servers) and `ntfy` (server + topic). The plain `webhook` kind is unchanged
   and additionally accepts `url_env` for URLs that embed a secret.
2. **Secrets are referenced, never stored.** Every secret-bearing field is an `*_env` key naming
   the environment variable that holds the value (`url_env` for the chat webhook URLs, whose
   token is in the path; `token_env` for the Discord bot token and an NTFY bearer token;
   `username_env`/`password_env` for NTFY Basic auth and per-MQTT-server credentials). Values are
   resolved with `ravn.util.read_secret`: environment first, then `/run/secrets/<lowercase
   name>`. `ravn --check` (and startup) fail when a referenced variable is unset; the error names
   the variable, never the value. All resolved values are registered with the log redactor.
3. **Chat sinks get a rendered alert, not the raw document.** The task document echoes
   request-controlled text, so the rendering is sanitised (control characters removed) and
   capped at 1900 characters — under Discord's 2000-character content limit, so no platform
   truncates mid-URL — with per-value caps. Payloads per platform: Mattermost/Slack
   `{"text": …}` (+ optional `channel`/`username`), Discord webhook `{"content": …}`, Teams a
   MessageCard. `mqtt` and `ntfy` carry the rendering by default and the full task document
   with `format: json`.
4. **`discord_app`** posts `{"content": …}` to
   `https://discord.com/api/v10/channels/{channel_id}/messages` with
   `Authorization: Bot <token>`: the host is a constant, only the operator-configured channel id
   varies. The channel id is a snowflake and validated as one.
5. **`mqtt`** publishes once per configured server with paho-mqtt (QoS 0–2, optional retain,
   TLS on by default), run in `asyncio.to_thread` because the SDK is synchronous. One server
   down does not stop the others; if any server failed, the sink counts as failed.
6. **`ntfy`** posts to `{server}/{topic}` with `Title`/`Priority` headers and exactly one auth
   style — Bearer token, Basic username/password, or none — validated at load.
7. **Delivery stays best effort.** A failing sink is logged and skipped and never fails the
   task (ADR-0010). httpx error text embeds the request URL, which for webhooks holds the token,
   so HTTP delivery failures are logged with the error class and status only, never the
   traceback.
8. **The `RAVN_` prefix stays.** An environment is shared (docker compose, Kubernetes, CI), and
   generic names like `PORT`, `API_TOKEN`, `LOG_LEVEL` or `REDIS_URL` are exactly what other
   services set; the prefix namespaces Ravn's variables, matches the `/run/secrets` file naming,
   and keeps the "unknown `RAVN_*` are ignored" rule safe. The alerting `*_env` references
   follow the same convention (`RAVN_ALERT_*` in the examples).

## Consequences

- **One new dependency:** `paho-mqtt` (Eclipse license, maintained, wheel) for the MQTT sink —
  allowed by ADR-0003. Everything else is httpx, already a dependency.
- **Validation is fail-fast:** a sink whose env var is missing, whose resolved webhook URL is
  not `https://`, whose channel id is not a snowflake, or whose NTFY auth mixes styles is a
  configuration error at startup and in `ravn --check`.
- **Secrets are redacted** from logs because `build_services` registers every referenced
  variable's value with the redactor.
- **No new endpoint and no caller-supplied destination** exists: a request still only names sinks
  by their configured `name`, and an unknown name is a 422.
- **Tests mock the boundary:** HTTP via respx, MQTT via a monkeypatched `alerts.mqtt_publish`; no
  test opens a socket (NFR-MAINT-04).
