# Bot applications: the fire-and-forget contract

Ravn is the **central gateway to the intelligence services** (ADR-0028, amending ADR-0022):
it holds the provider API keys (env or `/run/secrets`) and performs the queries itself, so bots
and MCP clients authenticate to Ravn once and never need their own service keys. Feed ingestion
and alerting stay with bot applications outside this repo, and since ADR-0025 Ravn stores no
results by id. Bots ask Ravn over the REST API (TCP, never WebSockets) and receive the answers —
already enriched by the providers — on a signed callback URL. This document is the contract
between Ravn and a bot. Decision records:
[ADR-0025](adr/0025-fire-and-forget-bots-lookup-cache.md),
[ADR-0028](adr/0028-centralised-providers.md). Signed bot tokens and unique webhook URLs are
implemented — see [ADR-0026](adr/0026-signed-bot-credentials.md) and
[PLAN-TOKENIZATION.md](../PLAN-TOKENIZATION.md).

## 1. Authentication

The operator issues your bot one of two signed credentials with the admin secret
(`RAVN_ADMIN_SECRET`, ADR-0026, [PLAN-TOKENIZATION.md](../PLAN-TOKENIZATION.md)):

- a **bearer token** (`ravn_bt_…`, created on `POST /v1/bot/tokens`) sent on every call:

  ```
  Authorization: Bearer ravn_bt_…
  ```

- or a **unique webhook URL** (`/bot/hook/<id>.<sig>`, created on `POST /v1/bot/webhooks`) that
  you POST questions to directly — the URL itself is the credential, no header needed.

Both carry a lifetime of 1–365 days or forever (`days: null`), are signed with the central
ML-DSA-65 post-quantum private key on issuance and verified with the public key (open at `GET /v1/bot/jwks`)
on every request, and are revocable by the operator at any time. Plain ADR-0023 tokens
(`ravn_tok_…`, from `POST /v1/tokens`) and the bootstrap `RAVN_API_TOKEN` also keep working.

A valid credential can do everything (ADR-0006): run every lookup, start every task.

### Where a bot asks

| Surface | Endpoints |
|---|---|
| Bot query surface | `GET /bot/lookups`, `POST /bot/lookup/{function}`, shortcuts `POST /bot/ip` `/bot/domain` `/bot/url` `/bot/hash` `/bot/vulnerability`, `POST /bot/tasks`, `POST /bot/hook/<id>.<sig>`, plus ADR-0030: `GET /bot/providers`, `POST /bot/provider/{provider}/lookup/{function}` |
| General API (any token) | `POST /v1/lookup/{function}`, `POST /v1/tasks`, `GET /v1/providers`, `POST /v1/provider/{provider}/lookup/{function}`, … |

The `/bot/*` surface runs the same engine, lookup cache and fire-and-forget semantics as `/v1`.

## 2. Asking a question: one function, or a whole block

A single question is a **lookup function**:

```json
POST /v1/lookup/ip
{"value": "8.8.8.8", "callback_url": "https://bot.example.com/ravn/hook"}
```

A CIDR block is queried as **one whole range** by default (ADR-0030) — only the providers with
a range endpoint answer it, in a single call each, with no size cap:

```json
POST /v1/lookup/ip
{"value": "203.0.113.0/24"}
```

Add `"explode": true` to expand the block into its individual addresses instead (capped at
`RAVN_CIDR_MAX_ADDRESSES`). To run **one provider only** — e.g. just Shodan for a range — use
the per-provider call, on `/v1`, `/bot` or a webhook (`"provider": "shodan"`):

```json
POST /v1/provider/shodan/lookup/ip
{"value": "203.0.113.0/24"}
```

A larger question is a **task**: a block of text that Ravn maps to the right lookup function per
indicator and dispatches asynchronously — lookups of different functions run in parallel,
lookups of the same function one at a time (the lookup cache, below, makes that correct):

```json
POST /v1/tasks
{"text": "8.8.8.8 example.com", "callback_url": "https://bot.example.com/ravn/hook"}
```

`POST /v1/tasks` with a `callback_url` answers `202` **straight away** with the task document
(and `callback_secret` when a callback was registered); with a blank `callback_url` the
connection is held and the finished task document is answered on the same session with `200`.
The task is closed when it reaches `finished` or `failed`.
`POST /v1/lookup/{function}` answers `200` synchronously with the standard envelope.

### The lookup cache

Only individual lookups are cached — per indicator value (hash, IP, domain name/FQDN, URL, …)
under `"<function>|<ioc type>|<value>"`, for `RAVN_RESULT_RETENTION`. A recently asked
question about the same value is answered from the cache with the same result id. Whole
responses and task documents are **not** cached, and results are not stored by id anymore:
keep what your callback delivered. `GET /v1/results/{id}/json` is gone (ADR-0025).

## 3. Registering a callback URL on every call

Every call accepts an optional `callback_url` (https only, no embedded credentials). Ravn
converts the registration into a **shared secret**:

```
callback_secret = HMAC-SHA256(RAVN_CALLBACK_MASTER_SECRET, "<callback_url>|<call_id>")
```

The secret is returned **once**, in the 202/200 response as `callback_secret`. Only its SHA-256
hash is stored with the call. Keep it like a password: it is the proof that a callback came
from Ravn.

## 4. Receiving the answer: piece by piece, then the whole

When a call registered a `callback_url`, Ravn POSTs JSON documents to it, each signed:

- `POST /v1/tasks` with a callback → **one POST per finished target as it completes**
  (piece by piece: `{"task_id", "target": {…}, "result": {id, ioc, verdict, …} | null}`), and
  when the task reaches a final state **one final POST with the whole task document** (the same
  JSON `GET /v1/tasks/{id}` returns: state, targets with per-indicator `result_id`, counts).
- `POST /v1/lookup/{function}` with a callback → the **lookup response** (the same JSON the
  POST returned: recognised indicators, result ids, verdict) POSTed when the call is done.

Headers on every delivery:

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

## 5. What a bot does with the answers

The task document and the per-target pieces list every indicator Ravn recognised
(`targets[].value`, `ioc_type`, `lookup`, `result_id`) **with the provider verdicts already
attached** (`entries[]` per result, ADR-0028) — the bot does not need its own keys for the
services Ravn is configured with; it only adds its own extra sources if it has any, and runs its
own feed ingestion and alerting. Progress while a task runs:
`GET /v1/tasks/{id}` and `GET /v1/tasks/{id}/events` (long-poll with `?after=&wait=`).

## 6. MCP (for AI-assistant bots)

The same lookup functions are MCP tools at `/mcp` (Streamable HTTP, same bearer token), one
tool per lookup function (`lookup_ip`, `lookup_domain`, …), for AI assistants (ADR-0012,
ADR-0025) — plus one dedicated tool per provider, `provider_<provider>_<function>`
(e.g. `provider_shodan_ip`), so an assistant can run a single tool without the whole fan-out
(ADR-0030). Range-accepting tools (`lookup_ip`, `provider_*_ip`) take an `explode` argument:
false (default) queries a CIDR as one whole range, true expands it into addresses. The 2026-07-28 MCP specification standardizes stdio and Streamable HTTP only — there
is no WebSocket transport — so `/mcp` stays on Streamable HTTP and bots use REST, not
WebSockets. An assistant may send several tool calls simultaneously: each `POST /mcp` is handled
individually and concurrently, with the same per-function serialization and lookup cache as
the REST API.
