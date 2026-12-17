# Bot applications: the integration contract

Since ADR-0022 Ravn has no in-process intelligence sources, no feed ingestion and no subscriber
sinks. **Bot applications own all of that**: they call Ravn's API, receive the work through a
signed callback, and do the enrichment, ingestion and alerting themselves. This document is
the contract between Ravn and a bot. The decision record is [ADR-0022](adr/0022-remove-providers-feeds-subscribers.md).

## 1. Authentication

Get a bearer token from the operator (created with the admin secret on `POST /v1/tokens`,
see [api-tokens.md](api-tokens.md)) and send it on every call:

```
Authorization: Bearer ravn_tok_…
```

A valid token can do everything (ADR-0006): run every lookup, start every task, read every
result.

## 2. Registering a callback URL on every call

Every call accepts an optional `callback_url` (https only, no embedded credentials):

```json
POST /v1/tasks
{"text": "8.8.8.8 example.com", "callback_url": "https://bot.example.com/ravn/hook"}
```

Ravn converts the registration into a **shared secret**:

```
callback_secret = HMAC-SHA256(RAVN_CALLBACK_MASTER_SECRET, "<callback_url>|<task_id>")
```

The secret is returned **once**, in the 202/200 response as `callback_secret`. Only its
SHA-256 hash is stored with the task. Keep it like a password: it is the proof that a callback
came from Ravn.

## 3. Receiving the answer

When the call's work is done, Ravn POSTs the JSON document to the `callback_url`:

- `POST /v1/tasks` with a callback → the finished **task document** (the same JSON
  `GET /v1/tasks/{id}` returns: state, targets with per-indicator `result_id`, counts).
- `POST /v1/lookup/{function}` with a callback → the **lookup response** (the same JSON the
  POST returned: recognised indicators, result ids, verdict).

Headers:

```
Content-Type: application/json
X-Ravn-Timestamp: 1760000000
X-Ravn-Signature: v1=<HMAC-SHA256(callback_secret, "<X-Ravn-Timestamp>.<raw body>")>
```

Verify before reading the body (reference implementation: `ravn.core.callbacks.verify_signature`):

```python
import hashlib, hmac


def verify(secret: str, timestamp: str, body: bytes, signature: str) -> bool:
    expected = (
        "v1="
        + hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    )
    return hmac.compare_digest(expected, signature)
```

Rules: answer `2xx` quickly (Ravn waits at most `RAVN_CALLBACK_TIMEOUT_SECONDS`, retries once
after 5 s, and gives up — a slow bot loses callbacks). Ravn never follows redirects. Do not put
the secret in the URL.

## 4. What a bot does with the task

The task document lists every indicator Ravn recognised (`targets[].value`, `ioc_type`,
`lookup`, `result_id`). The bot enriches them with its own sources, ingests feeds, alerts
chat channels — anything that used to be a provider, feed or subscriber in Ravn. `GET
/v1/results/{result_id}/json` returns a stored lookup result; `GET /v1/tasks/{id}/events`
replays a task's event log (`?after=&wait=` long-polls).

## 5. MCP

The same functions are MCP tools at `/mcp` (Streamable HTTP, same bearer token), one tool per
lookup function (`lookup_ip`, `lookup_domain`, …), for AI assistants (ADR-0012).
