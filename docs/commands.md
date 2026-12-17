# Commands and endpoints

The API surface of Ravn (ADR-0007, amended by ADR-0022 and ADR-0025). Everything under `/v1` and
`/mcp` needs a bearer token (ADR-0006, ADR-0023); the token endpoints need the admin secret.
Bots are fire-and-forget clients: they ask over REST and receive the answer on a signed
`callback_url` (docs/bots.md). Signed bot tokens and unique webhook URLs are planned in
[PLAN-TOKENIZATION.md](../PLAN-TOKENIZATION.md).

## Lookup functions

A lookup function is one YAML file in `lookups/` and one endpoint
`POST /v1/lookup/{function}`. Five ship today:

| Function | Endpoint | Accepts |

|---|---|---|

| `ip` | `POST /v1/lookup/ip` | IPv4/IPv6 addresses, a CIDR block or an `a-b` range (expanded to at most `RAVN_CIDR_MAX_ADDRESSES` addresses) |

| `domain` | `POST /v1/lookup/domain` | Domains |

| `url` | `POST /v1/lookup/url` | URLs |

| `hash` | `POST /v1/lookup/hash` | MD5/SHA1/SHA256/SHA512 file hashes |

| `vulnerability` | `POST /v1/lookup/vulnerability` | CVE IDs, Microsoft KB numbers |

`GET /v1/lookups` lists them; `GET /v1/lookup/{function}` returns one function's definition.

### `POST /v1/lookup/{function}`

```json
{"value": "8.8.8.8", "callback_url": "https://bot.example.com/ravn/hook"}
```

Answers `200` with the standard envelope: `lookup`, `targets`, `results[]` (`id`, `ioc`,
`verdict` — `unknown` in-process, ADR-0022 —, timestamps) and, when a
`callback_url` was registered, `callback_secret` (returned once). With a `callback_url`,
the same envelope is also POSTed to the URL, signed (docs/bots.md).

Repeat questions are answered from the **lookup cache** (ADR-0025): one entry per
`"<function>|<ioc type>|<value>"` (IP, hash, domain/FQDN, URL, …) with the same result `id`,
kept for `RAVN_RESULT_RETENTION`. Whole responses are not cached and results are not stored
by id — there is no results endpoint anymore.

Example:

```json
{
  "lookup": "ip",
  "targets": 1,
  "results": [
    {"id": "018f…", "ioc": {"type": "ipv4", "value": "8.8.8.8", "original": "8.8.8.8"},
     "verdict": "unknown",
     "started_at": "…", "finished_at": "…"}
  ],
  "callback_secret": null
}
```

## Tasks

### `POST /v1/tasks`

```json
{"text": "8.8.8.8, example.com, CVE-2024-3400",
 "callback_url": "https://bot.example.com/ravn/hook"}
```

Answers `202` straight away with the task document: `id` (UUIDv4), `state`, `targets[]`
(each with its own UUIDv4, `value`, `ioc_type`, `lookup`, `state`), `skipped`, and
`callback_secret` when a callback was registered. Indicators beyond `RAVN_TASK_MAX_IOCS` are
counted in `skipped`; indicators no function accepts are targets in state `unsupported`.

Dispatch is asynchronous (ADR-0025): lookups of different functions run in parallel (at most 3
at a time), while lookups of the same function are serialized on the engine's per-function
lock so the lookup cache is never bypassed. No rate limiting is implemented.

With a `callback_url`, Ravn POSTs **piece by piece** — one signed POST per finished target
(`{"task_id", "target": {…}, "result": {…} | null}`) — and, when the task reaches
`finished`/`failed`, one final signed POST with the whole task document (ADR-0022, ADR-0025).

- `GET /v1/tasks?state=open|all|queued|running|finished|failed` lists tasks.
- `GET /v1/tasks/{id}` returns one with per-target state.
- `GET /v1/tasks/{id}/events?after=&wait=` replays its event log (long-poll up to
  `RAVN_EVENT_WAIT_MAX_SECONDS`).

Cached lookups, tasks and events are kept for `RAVN_RESULT_RETENTION` (default 24 h).

## API tokens (ADR-0023, docs/api-tokens.md)

The endpoints need `Authorization: Bearer <RAVN_ADMIN_SECRET>` and fail closed when it is unset.

| Endpoint | What it does |

|---|---|

| `POST /v1/tokens` `{"description": "slack-bot"}` | `201` with `access_key` (`ravn_ak_…`), `token` (`ravn_tok_…`, shown once), description, `created_at` |

| `GET /v1/tokens` | Every access key with description and timestamps — never the token |

| `DELETE /v1/tokens/{access_key}` | Revoke; `204`, idempotent, `404` for an unknown key |

The returned `token` is a bearer token for every `/v1` and `/mcp` call.

## MCP

`POST /mcp` speaks MCP over Streamable HTTP with the same bearer token: one tool per lookup
function (`lookup_ip`, `lookup_domain`, `lookup_url`, `lookup_hash`, `lookup_vulnerability`),
each returning the same envelope as the REST lookup (ADR-0012). The 2026-07-28 MCP spec has no
WebSocket transport (stdio and Streamable HTTP only), so `/mcp` stays on Streamable HTTP and
bots use REST, not WebSockets (ADR-0025). A client may send several tool calls simultaneously;
each `POST /mcp` is handled individually and concurrently, with the same per-function
serialization and lookup cache as the REST API.

## Health and metrics

- `GET /healthz` — alive. `GET /readyz` — 503 when the database is unreachable.
- `GET /health` — open: status, version, uptime, database and event-log state.
- `GET /metrics` — Prometheus when `RAVN_METRICS_ENABLED=true`.
