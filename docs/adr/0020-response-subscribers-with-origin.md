# ADR-0020: response subscribers — app bots that answer where the question came from

- **Status:** Accepted
- **Date:** 2026-12-18
- **Amends:** [ADR-0018](0018-alerting-subscribers.md) (adds the app-bot kinds and the inline reply), [ADR-0010](0010-async-tasks-and-subscribers.md) (a task can carry an `origin`)
- **Does not change:** [ADR-0006](0006-open-access.md), [ADR-0008](0008-remove-chat-interfaces.md) (still no *inbound* chat interface: a bot front end is an external program that calls `POST /v1/tasks` with an `origin`; Ravn only answers outbound), NFR-SEC-01/02 (secrets stay in env vars, destinations stay operator configuration or fixed API bases)

## Context

ADR-0018's sinks notify: a finished task is posted to a webhook URL or a configured channel.
When a bot in Slack, Mattermost, Teams or Discord asks Ravn something on behalf of a user, the
useful answer is a reply to the message that asked — in the same thread — not a new post in
some channel. For that, the request has to say where it came from (platform, channel, thread,
message id), and the sink has to be able to post there. ADR-0010 forbade caller-supplied *URLs*;
an origin is not a fetch target, it is a coordinate inside a platform the operator already
configured a bot for, and the bot's own API base (or the configured Mattermost/Teams service
URL) is where the answer goes.

## Decision

1. **A task may carry an `origin`** (`Origin` in `core/models.py`): `platform` (`slack`,
   `mattermost`, `teams`, `discord`), `channel_id`, and optional `message_id` and `thread_id`.
   `POST /v1/tasks` and `POST /v1/scan/{function}` accept it in the body; it is stored on the
   `Job`, so it is part of the published task document and of `GET /v1/tasks/{id}`. A request
   without one is unchanged. The origin is never used as a URL (NFR-SEC-02).
2. **New subscriber kinds `slack_app`, `mattermost_app`, `teams_app`**, and `discord_app` gains
   the reply: each posts as a bot — `token_env` holds the bot token; `slack_app` talks only to
   the fixed `https://slack.com/api` base, `mattermost_app` to the configured https `server`,
   `teams_app` to the Bot Framework service URL in `url_env`, `discord_app` to the fixed Discord
   API base as before. An optional `channel_id` is the fallback channel/conversation when the
   task has no origin for that platform.
3. **When the finished task's origin matches the kind's platform, the answer is inline:**
   - Slack: `chat.postMessage` with `thread_ts` = the origin's `thread_id` or `message_id`;
   - Mattermost: `POST {server}/api/v4/posts` with `root_id` = the origin's `message_id` or
     `thread_id`;
   - Teams app bot: `POST {service_url}/v3/conversations/{channel_id}/activities/{message_id}` —
     the Bot Framework `replyToId` form, so Teams shows the answer as a response to the
     message the question came from — and `…/activities` (no id) when there is no message to
     reply to;
   - Discord: `POST /channels/{channel_id}/messages` with `message_reference: {message_id}`.
   Without a matching origin, the kinds post to their configured `channel_id` (`discord_app`
   keeps its ADR-0018 behaviour there: the rendered alert).
4. **The response payload is the raw task document as JSON** for now — sanitised and capped at
   the shared 1900-char alert limit (under Discord's 2000), never a rendering. Formatting the
   content into a per-platform layout is a later change that touches only `alerts.py` and the
   app-kind delivery methods.
5. **Delivery stays best effort** (ADR-0010/0018): a failing sink is logged (class and
   status only, never the URL or token) and skipped, and never fails the task. Validation at
   load/`ravn --check` is fail-fast as for ADR-0018: `token_env` set, `server`/`url_env`
   https, and the kind's allowed fields only.

## Consequences

- **The bot front end is external.** A Slack/Teams/etc. bot calls `POST /v1/tasks` (or
  `/v1/scan/{function}`) with `subscribers: ["teamsbot"]` and its own `origin`; Ravn answers
  inline when the task finishes. Nothing in Ravn listens for chat events (ADR-0008 still
  holds).
- **Teams has both shapes**: the `teams` webhook kind (MessageCard, ADR-0018) for one-way
  alerts, and `teams_app` (Bot Framework) when an answer must be a reply. The app bot's
  `url_env` is the conversation service URL, operator configuration, so NFR-SEC-02 holds.
- **The published payload grew one field** (`origin`, null for plain API calls); existing
  subscribers ignore it.
- **Tests mock the platform boundaries** with respx (fixed Slack/Discord bases, configured
  Mattermost/Teams URLs); no test opens a socket.
- **Requirement:** FR-ENG-16 is the new requirement.
