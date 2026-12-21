# Architecture

Ravn is HackITGuys' threat-intelligence **API core**: it recognises indicators of compromise,
runs lookup functions and asynchronous tasks, and delivers the answers to registered callback
URLs with a signed, per-call shared secret. The intelligence sources, feed ingestion and
alerting sinks are **not** in Ravn anymore — bot applications own them and talk to Ravn through
the API and callbacks (ADR-0022, [docs/bots.md](bots.md)).

## 1. Overview

- **One surface, two front ends:** the HTTP API (`/v1/...`) and an MCP endpoint at `/mcp`
  (ADR-0012), in one process, one port, one token policy.
- **Bots are fire-and-forget integrations over REST/TCP** (never WebSockets). Every call may
  register a `callback_url`; Ravn converts the registration into a shared secret (HMAC of URL
  + call id under a managed master secret) and POSTs the signed answer when the work is done —
  for a task piece by piece per finished target and finally the whole document (ADR-0022,
  ADR-0025, docs/bots.md). Only individual lookups are cached, per indicator; results are not
  stored by id.
- **Tokens, not one static password:** a managed admin secret (`RAVN_ADMIN_SECRET`) creates
  and revokes bearer tokens through `/v1/tokens`; `RAVN_API_TOKEN` remains as a bootstrap
  bearer token (ADR-0023, docs/api-tokens.md).
- **Maintainable without AI:** plain typed Python, locked dependencies identified by PURL,
  digest-pinned images (ADR-0021), ADRs for decisions, tests that never touch the network.

## 2. Runtime model

`ravn` (or `python -m ravn`) starts:

- **the HTTP API** (uvicorn): lookups, tasks, token management, health, metrics, `/mcp`
- **housekeeping**, which every hour purges the expired lookup cache, tasks and task events

`ravn --check` validates the environment and the lookup files, prints warnings for unset
secrets, and exits; CI runs it. There are no subcommands (ADR-0008).

**The API is the component whose death matters.** If uvicorn stops, Ravn logs CRITICAL and
cancels the other jobs.

**One image.** The Dockerfile has `ENTRYPOINT ["ravn"]` and no `CMD`; arguments pass through
(`docker run <image> --check`).

**State lives in one SQLite database** under `RAVN_DATA_DIR` (default `/data`). See §8.

## 3. Source layout

```
src/ravn/
  __main__.py            the `ravn` entrypoint: serve, or `--check` and exit
  config.py              pydantic-settings: RAVN_* env + /run/secrets
  logging.py             RFC 5424 levels, JSONL file handler, secret redaction
  metrics.py             Prometheus counters/histograms (served when RAVN_METRICS_ENABLED=true)
  services.py          wires everything from Settings
  util.py                durations, secrets, bounded JSON, time
  adapters/
    api.py               the REST API: lookups, tasks, results, tokens, health
    mcp.py               MCP over Streamable HTTP at /mcp (ADR-0012)
  core/
    ioc.py               IoC recognition, normalisation, refanging, CIDR/range expansion
    models.py            IoC, Request, LookupResult, Verdict
    lookups.py           lookup functions from lookups/*.yaml
    engine.py            runs one lookup: cache first, per-function lock, cache the answer
    jobs.py              tasks: TaskStore (SQLite), TaskRunner, event log, piece-by-piece callbacks
    events.py            the task event log: Redis (ADR-0015) or SQLite fallback
    callbacks.py         callback registration, shared-secret derivation, signed delivery
    tokens.py            the api_tokens store: create/list/revoke/validate (ADR-0023)
    keys.py              the central ML-DSA-65 post-quantum pair for bot credentials (ADR-0026/0027)
    botauth.py           signed bot tokens + webhook URLs: issue/verify (ADR-0026)
    botcreds.py          the bot_credentials registry: create/list/revoke/check (ADR-0026)
    db.py                the single SQLite database
    stores.py            the lookup cache (one entry per function + indicator, ADR-0025)
lookups/*.yaml           the lookup functions (declarative)
tests/                   no network; respx for the callback deliveries
```

## 4. Data model

| Object | Meaning |
|---|---|
| `IoC` | One indicator: `type` (`ipv4`, `ipv6`, `cidr`, `domain`, `url`, `md5`/`sha1`/`sha256`/`sha512`, `email`, `cve`, `kb`, `asn`, `btc`, `attack`, `phone`, …), normalised+refanged `value`, and the `original` text |
| `Request` | One question: the lookup function name, plus an optional `provider` scope on the per-provider calls (ADR-0030) |
| `LookupResult` | One answer: the IoC, the request, the verdict (`unknown` in-process — enrichment is the bots'), timestamps, a UUIDv7 id (the id of its lookup-cache entry) |
| `Target` | One indicator inside a task, with its own UUIDv4, state and result id |
| `Job` | One asynchronous task: UUIDv4, state, targets, event log, optional `callback_url` + `callback_secret_hash` |
| `TaskEvent` | One step of a task, in its event log |
| `api_tokens` row | One API token: `access_key`, SHA-256 of the token, description, created/revoked/last-used |
| `bot_credentials` row | One signed bot credential (token or webhook): id, kind, description, start_date, registered_days (NULL = forever), SHA-256 of the credential, revoked/last-used (ADR-0026) |
| `lookup_cache` row | One cached lookup answer: key `"<function>\|<provider or *>\|<ioc type>\|<value>"`, created_at, payload (ADR-0025, provider scope added by ADR-0030) |

Naming rule (ADR-0009, amended by 0022): a **lookup function** is one question
(`POST /v1/lookup/{name}`); a **task** is an asynchronous job (`POST /v1/tasks`). There is no
third kind.

## 5. Providers, feeds and subscribers

**Providers are back and centralised (ADR-0028, amending ADR-0022):** Ravn holds the service
API keys (env or `/run/secrets`, redacted from logs) and performs the queries to the
intelligence services itself, so bots and MCP clients only authenticate to Ravn. A provider is
one YAML file in `providers/*.yaml` (`src/ravn/core/providers.py`): `base_url` (https only),
`accepts`, the auth header + `key_env`, `path_template`, and the `verdict_path`/`verdict_map`
that turn the response JSON into a verdict. A provider without a key answers
`status: "not_configured"`. Shipped providers: `abuseipdb`, `ipinfo`, `shodan`, `criminalip`,
`c99`, `urlscan`, `urlquery`, `virustotal`, `abusech`, `malwarebazaar`, `malpedia`, `nvd`,
`vulncheck`, `github`, `dependencytrack`, `otx`, `hibp` (breaches **and** infoleak/paste
search — one provider querying both endpoints per email), plus the keyless domain checkers
`certsh` (crt.sh), `caa` (CAA via DoH) and `ctlogs` (Cert Spotter) — **MISP, FreshRSS, CIRCL and
Mnemonic are removed as providers** (future providers, see TODO.md). Feed
ingestion and alerting sinks stay with
bot applications (ADR-0022 unchanged there), driven by the signed callbacks of §6. The data
model consequence: a
`LookupResult` carries one `ProviderEntry` per queried provider and its `verdict` is the
aggregated worst of them.

## 6. Lookups, tasks and callbacks

### The lookup function

`POST /v1/lookup/{function}` takes `{"value": …, "callback_url": …, "explode": …}`. The value is
parsed against the function's `accepts` (an `ip` function also takes a CIDR block or `a-b`
range; a CIDR block is **one whole-range target** by default — only `cidr`-accepting providers
are queried, uncapped — and `"explode": true` expands it into addresses, capped at
`RAVN_CIDR_MAX_ADDRESSES`; ADR-0030). One result per distinct target is returned in the
standard envelope (`ravn.core.output.LookupResponse`): `lookup`, `provider` (set on the
per-provider calls `POST /v1/provider/{provider}/lookup/{function}`, ADR-0030), `targets`,
`results[]` with `id`, `ioc`, `verdict`, timestamps, plus a flat `entries[]` list with one
`ProviderEntry` per queried provider (`provider`, `status`, `verdict`, timings — the raw
service response is not echoed), and `callback_secret` when a callback was registered. With a
`callback_url`, the same envelope is also POSTed there, signed (below). The engine fans the lookup
out to every configured provider accepting the IoC type (`_query_providers`), each under the
per-function lock, and aggregates the worst verdict.

Since ADR-0025 every answer is first looked up in the **lookup cache**
(`"<function>|<provider or *>|<ioc type>|<normalised value>"`, TTL `RAVN_RESULT_RETENTION`) — a recently asked
question about the same IP, hash, domain/FQDN, URL, … is answered from the cache with the same
result id. The cache is checked and filled under a **per-function lock**, so lookups of the
same type are serialized and never run twice concurrently; different functions run in parallel.
Whole responses are not cached, and results are not stored by id (no `GET /v1/results/...`).

### The task

`POST /v1/tasks` takes `{"text": …, "callback_url": …}`. With a `callback_url` it answers
`202` straight away with the task id (and `callback_secret` when registered); with a blank one
it **holds the connection open** and answers `200` with the finished task document on the same
session (`TaskRunner.wait_terminal`, woken by each event rather than polling). Either way it
extracts every indicator in the text (up to `RAVN_TASK_MAX_IOCS`; the rest are counted as
`skipped`), maps each to the lookup function that accepts its type, and dispatches the
lookups asynchronously: at most 3 at a time, with same-type lookups serialized as above.
Progress is in `GET /v1/tasks/{id}`; every step is appended to the event log
(`GET /v1/tasks/{id}/events?after=&wait=`).
When the task reaches `finished` or `failed`, its `callback_url` receives the answer
fire-and-forget: one signed POST per finished target as it completes, then the whole task
document, signed.

### The callback contract (ADR-0022, docs/bots.md)

- Registration: `callback_secret = HMAC-SHA256(RAVN_CALLBACK_MASTER_SECRET, "<callback_url>|<task_id>")`,
  returned once, stored only as SHA-256.
- Delivery: `POST callback_url`, body = JSON document, headers
  `X-Ravn-Timestamp: <unix s>`, `X-Ravn-Signature: v1=<HMAC-SHA256(secret, "<timestamp>.<body>")>`.
  A task's callback gets one POST per finished target (piece by piece) and a final POST with
  the whole task document; a lookup's callback gets the response envelope (ADR-0025).
- One retry after 5 s; a failed delivery is logged and never fails the task. No redirects, no
  credentials in the URL, https only.
- Reference verifier for bots: `ravn.core.callbacks.verify_signature`.

## 7. Access

The bearer token is the only gate (ADR-0006): anyone with a valid credential can run every
function and start every task. Valid credentials are the bootstrap
`RAVN_API_TOKEN` (if set), every non-revoked token in the `api_tokens` table (revocation is
immediate because every request re-checks the store; ADR-0023, docs/api-tokens.md), and every
signed bot token (`ravn_bt_…`, verified against the central ML-DSA-65 public key and the
`bot_credentials` registry; ADR-0026). The `/v1/tokens` and `/v1/bot/*` management endpoints need
the managed admin secret `RAVN_ADMIN_SECRET` and fail closed when it is unset; the public key is
open at `GET /v1/bot/jwks`. Tokens are compared in constant time; secrets are redacted from
logs. Bots may instead use a unique webhook URL `/bot/hook/<id>.<sig>` as their credential
(ADR-0026, [PLAN-TOKENIZATION.md](../PLAN-TOKENIZATION.md)).

## 8. Storage

One SQLite database at `RAVN_DATA_DIR/ravn.sqlite3` (WAL): `lookup_cache` (one cached answer
per function + indicator, ADR-0025), `tasks`,
`task_events` (the event-log fallback, ADR-0015), `api_tokens` and `bot_credentials` (ADR-0026).
The generated bot signing key (when `RAVN_BOT_SIGNING_KEY` is unset) is persisted at
`RAVN_DATA_DIR/bot_signing_key.pem` (0600). The task event log lives
in Redis when `RAVN_REDIS_URL` is set (one list per task under
`<RAVN_REDIS_KEY_PREFIX>:events:<task id>`, expiring with the retention), else in
`task_events`. Cached lookups, tasks and events are purged after `RAVN_RESULT_RETENTION`
(default 24 h). `/data` is the only writable path in the container.

## 9. Traffic Light Protocol (TLP): dropped

TLP labels were removed by ADR-0024: with the sources in bots (ADR-0022), Ravn just fetches and
returns lookups, and a label on the core would describe nothing. Marking and sharing policy
live with the bots, where the data is.

## 10. Threat-intel formats: removed with the feeds

STIX/TAXII/MISP import, export and the local intel store were removed by ADR-0022 together with
the feeds. Bots own the formats they need. (The old ADRs 0004/0005/0013/0017 remain in the
record, marked superseded.)

## 11. Rendering and i18n (removed)

Gone with the chat interfaces (ADR-0008). Ravn writes English only.

## 12. Security model

| Threat | Control |
|---|---|
| **Leaked tokens/secrets** | Tokens are hashed (SHA-256) at rest and shown once; the admin and callback master secrets come from env or `/run/secrets` only; a log filter redacts every configured secret; error responses carry no secrets |
| **SSRF via callbacks** | `callback_url` must be https with no embedded credentials; Ravn never follows redirects on delivery and never fetches any other caller-supplied URL |
| **Forged callbacks** | Every delivery is HMAC-signed with the per-call shared secret; bots verify with `verify_signature` before reading the body |
| **Untrusted data** | Indicator values are length-limited and returned as JSON; the API sends `X-Content-Type-Options: nosniff` and `Cache-Control: no-store` |
| **Access** | Ravn shows every result to every token holder (ADR-0006 as amended by 0024), so the boundary is the token |
| **Configuration disclosure** | `/healthz`, `/readyz`, `/health` are open and return status/timings only; everything else needs a token |
| **Unwanted callers** | No valid token → 401 on every `/v1` and `/mcp` call, constant-time compare; revoke a token and it stops working on the next request |
| **DoS** | A task is capped at `RAVN_TASK_MAX_IOCS` indicators and runs at most 3 lookups at a time (same-type lookups serialize on a per-function lock, ADR-0025); a CIDR block is capped at `RAVN_CIDR_MAX_ADDRESSES`; inputs are length-limited. No rate limiting is implemented |
| **Supply chain** | `uv.lock` with hashes; every library identified by its PURL (`pkg:pypi/…`) in the lock and the image SBOM; images consumed by digest (`name@sha256:…`); pushed images carry an SBOM + provenance attestation, pass a trivy scan and a keyless cosign signature (ADR-0021, CI); Renovate keeps base-image tags current (the Dockerfile names them via `ARG`s), Dependabot keeps the Python packages and Actions current |
| **Container breakout surface** | Non-root user; read-only root filesystem (writes only to `/data` and `/tmp`); no shell needed at runtime |

## 13. Logging

RFC 5424 severity levels 0–7 (`EMERGENCY` … `DEBUG`), default NOTICE (`RAVN_LOG_LEVEL`). The log
file (`RAVN_LOG_FILE`) is rotating JSONL. **Events go to stdout and stderr so Docker catches
them** (`docker logs` shows both): stdout carries everything below WARNING, stderr carries
WARNING and above; the stream format is text or JSONL (`RAVN_LOG_STDOUT_FORMAT`, ADR-0025).
NOTICE is for significant events (start/stop, task lifecycle, token create/revoke, callback
delivery failures); IoC values only at INFO or lower; secrets are redacted.

## 14. Health

- `/healthz` — the process is alive.
- `/readyz` — 503 when the database cannot be reached.
- `/health` — open; status, version, uptime, database state, event-log backend and its
  reachability. Carries no configuration.
- `/metrics` — Prometheus when `RAVN_METRICS_ENABLED=true`: `ravn_lookup_runs_total`,
  `ravn_lookup_cache_total` (hit/miss), `ravn_lookup_duration_seconds`, `ravn_job_runs_total`,
  `ravn_callback_deliveries_total`, `ravn_refusals_total`.

## 15. MCP over Streamable HTTP

`/mcp` on the same app, same bearer token (ADR-0012, ADR-0025): one tool per loaded lookup
function, `lookup_<name>`. A tool call runs the same engine as `POST /v1/lookup/{name}` —
lookup cache and per-function serialization included — and returns the
same envelope. Evaluated against the MCP specification (revision 2026-07-28): stdio and
Streamable HTTP are the only standard transports (no WebSocket), so `/mcp` stays on Streamable
HTTP; a client may send several tool calls simultaneously, each handled individually and
concurrently. Bots that are AI assistants use this; bots that are apps use the REST API and
callbacks — never WebSockets.

## 16. The lookup response

One envelope for `POST /v1/lookup/{function}` and every MCP tool
(`ravn.core.output.LookupResponse`): `lookup`, `targets`, `results[]` (id, ioc, verdict,
started_at, finished_at), a flat `entries[]` list of `ProviderEntry` (one per queried provider;
ADR-0028), and `callback_secret` when the call registered a callback. Results are not stored by
id anymore (ADR-0025): the `id` is the lookup-cache entry's id. The TLP fields went away with
ADR-0024.
