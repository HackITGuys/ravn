# Architecture

This document describes how Ravn is built. Read it before changing any code. Requirements IDs (FR-…, NFR-…) refer to [requirements.md](requirements.md).

Ravn is served over **two front ends on one process**: a REST API, and an MCP endpoint for assistants. [ADR-0007](adr/0007-api-first-scope.md) made the FastAPI app the product, [ADR-0008](adr/0008-remove-chat-interfaces.md) removed the chat interfaces, the CLI and i18n, and [ADR-0012](adr/0012-mcp-streamable-http.md) brought MCP back as a second adapter over the same engine.

## 1. Overview

Ravn keeps the **ports-and-adapters** design of [ADR-0001](adr/0001-ports-and-adapters.md), with two adapters:

- **The core holds all logic.** That covers TLP, lookup functions, tasks, providers, the intel store and caching.
- **`adapters/api.py`** turns an HTTP request into a `Request` and returns a `LookupResult` or a `Job` as JSON. It contains no lookup logic.
- **`adapters/mcp.py`** exposes one tool per lookup function on `/mcp` of the same app (§15). It turns a tool call into the same `Request` and returns the engine's findings as JSON. It contains no lookup logic either.

```
HTTP client (bearer token, RAVN_API_TOKEN)          MCP client (same token, /mcp)
        │                                                   │
        │  POST /v1/lookup/{function}   {"value": "…", "tlp": "green"}
        │  POST /v1/tasks               {"text": "…", "tlp": "green"}
        ▼                                                   ▼
  Request{lookup, kind, query_tlp}
        │
  OPSEC check (query TLP) ── NOTICE log line
        │
  Lookup engine (lookups/*.yaml: IoC types → providers, verdict strategy)
        │  asyncio.wait with the function's overall timeout; one timeout per provider call
  Local intel store ─┬─ Provider registry ── TTL cache ── rate limiter ── circuit breaker
  (STIX/TAXII/MISP)  │                       │
                     └─ Providers (one module each: lookup() / submit() → Finding{tlp, …})
        │
  Result TLP label → LookupResult (JSON) → GET /v1/results/{id}/{json|stix|misp}
        │
  A task repeats this per indicator, records every step in its event log, and can publish
  the finished task to the configured subscribers.
        │
  Every answer is shaped once, as the standard IOC response (ADR-0013, §16): a flat
  `entries` list with one object per (service, indicator). MCP returns it directly (§15).
```

## 2. Runtime model

- **One process, one asyncio event loop.** The console script `ravn` (→ `src/ravn/__main__.py:main`) starts these jobs:
  - **uvicorn**, serving the FastAPI app on `RAVN_API_HOST` / `RAVN_API_PORT`. The MCP endpoint is a route on that same app (§15), so it shares the process, the port and the token
  - the **feed poller** (`feeds.run_forever`)
  - **housekeeping**, which every hour purges expired cache rows, results and tasks
  - the **reachability check** (`health.run_forever`), which every `RAVN_HEALTH_CHECK_INTERVAL` probes every provider endpoint and feeds `GET /health` (§14). Skipped when `RAVN_HEALTH_CHECK_INTERVAL=0`
- **`python -m ravn` is equivalent.** There are no subcommands: `run`, `lookup`, `feeds sync`, `check-config` and `i18n` are gone ([ADR-0008](adr/0008-remove-chat-interfaces.md)).
- **`ravn --check`** validates the environment, the lookup files, `subscribers.yaml` and `feeds.yaml`, prints a one-line summary and exits; it exits non-zero on a configuration error. This is what CI runs.
- **The API is the component whose death matters.** If uvicorn stops, Ravn logs CRITICAL and cancels the other jobs.
- **Vendor SDKs** ([ADR-0003](adr/0003-sdk-policy.md)): asynchronous ones (`vt-py`, `ipinfo`) run on the loop; synchronous ones (`shodan`, `OTXv2`) go through `self.sdk_call()`, which uses `asyncio.to_thread` so they never block it.
- **One image.** The Dockerfile has `ENTRYPOINT ["ravn"]` and no `CMD`.
- **State lives in one SQLite database** under `RAVN_DATA_DIR` (default `/data`). See §8.

## 3. Source layout

```
src/ravn/
  __main__.py            the `ravn` entrypoint: serve, or `--check` and exit
  config.py              pydantic-settings: RAVN_* env + /run/secrets
  logging.py             RFC 5424 levels, JSONL file handler, secret redaction
  metrics.py             Prometheus counters (exposed only when enabled)
  health.py              provider inventory, TCP reachability probes, program status
  services.py            builds and wires every component from Settings
  util.py                durations, secrets, size/depth-limited JSON
  core/
    ioc.py               detect / refang / normalise / validate / defang / extract / targets
    models.py            IoC, Fact, Finding (with ErrorInfo), LookupResult, Request, Verdict
    output.py            the standard IOC response (ADR-0013): LookupResponse + LookupEntry
    agent.py             the agent dataset for the MCP tools: deduplicated entries with a
                         per-source context block (ADR-0019)
    engine.py            runs a lookup or scan: OPSEC → providers → verdict → result TLP
    events.py            the task event log: one Redis list per task, SQLite fallback (ADR-0015)
    hashes.py            sibling hashes of a file found in a reply, for deduplication
    lookups.py           loads and validates lookups/*.yaml
    jobs.py              asynchronous tasks: planning, execution, event log
    subscribers.py       configured publication sinks (log, spool, webhook, alerting kinds)
    alerts.py            alert payloads/delivery: chat webhooks, Discord app, MQTT, NTFY
    cache.py             per-provider TTL cache (SQLite) + the Redis reply cache
    ratelimit.py         per-provider limiter, daily quota, circuit breaker
    stores.py            stored results
    db.py                the SQLite database
  intel/
    tlp.py               TLP model, ordering, mappings (STIX 1.0/2.0, MISP)
    stix.py              STIX 2.1 import/export
    taxii.py             TAXII 2.1 polling (taxii2-client)
    misp.py              MISP feeds, REST sync, event export
    feeds.py             feeds.yaml, sync and scheduling
    store.py             local intel store
  providers/
    __init__.py          the registry (PROVIDERS)
    base.py              BaseProvider, DatasetProvider, ProviderHTTP, helpers
    <name>.py            one module per source or family (abusech.py, vulnerabilities.py, …)
  adapters/
    api.py               FastAPI (REST, health, metrics) — no lookup logic
    mcp.py               MCP over Streamable HTTP at /mcp: one tool per lookup function (§15)
lookups/*.yaml           built-in lookup and scan definitions
config/subscribers.example.yaml  example subscribers.yaml
config/feeds.example.yaml  example feeds.yaml
tests/                   pytest; shared fixtures in conftest.py
  providers/fixtures/<name>/*.json   synthesised, sanitised API responses
```

## 4. Data model

All models are Pydantic v2 models (`src/ravn/core/models.py`). Field names are normative.

```python
class IoCType(StrEnum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    SHA512 = "sha512"
    EMAIL = "email"
    CVE = "cve"
    KB = "kb"  # a Microsoft Knowledge Base article number, e.g. KB5034441
    ASN = "asn"
    BTC = "btc"
    ATTACK = "attack"
    PHONE = "phone"  # E.164, e.g. "+31612345678"
    TEXT = "text"  # free text, e.g. ATT&CK names


class IoC(BaseModel):  # frozen
    type: IoCType
    value: str  # normalised and refanged, e.g. "example.com"
    original: str  # exactly what the caller sent


class Verdict(StrEnum):  # severity: malicious > suspicious > harmless > unknown
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    HARMLESS = "harmless"
    UNKNOWN = "unknown"


class Fact(BaseModel):
    label: str  # English label written by Ravn itself
    value: str  # either Ravn's own text or data from the source: UNTRUSTED


class ErrorType(StrEnum):  # what went wrong, one vocabulary for every source (ADR-0013)
    HTTP = "http"  # the source answered with an HTTP error status; ErrorInfo.code carries it
    TIMEOUT = "timeout"
    QUOTA = "quota"
    NOT_CONFIGURED = "not_configured"
    DISABLED = "disabled"
    OPSEC = "opsec"  # skipped because the query's TLP would disclose the indicator
    UNSUPPORTED = "unsupported"
    CIRCUIT_OPEN = "circuit_open"
    UNSAFE_REQUEST = "unsafe_request"
    UNREACHABLE = "unreachable"
    PARSE = "parse"
    PROVIDER = "provider"  # the provider translated the failure itself (ProviderError)
    INTERNAL = "internal"


class ErrorInfo(BaseModel):  # the standard error definition of an IOC response (ADR-0013)
    code: int | None = None  # HTTP status when the source answered with one, else null
    type: ErrorType
    message: str  # caller-readable text, never internals or secrets


class Finding(BaseModel):
    provider: str  # registry name, e.g. "abusech_threatfox"
    provider_name: str  # display name, e.g. "ThreatFox"
    ioc: IoC
    status: Literal["ok", "not_found", "error", "timeout", "skipped"]
    verdict: Verdict = Verdict.UNKNOWN
    score: int | None = None  # 0–100, higher = more malicious
    facts: list[Fact] = []
    tags: list[str] = []  # untrusted
    links: list[str] = []  # https links to the provider's own web UI
    tlp: TLP
    raw: dict[str, Any] = {}  # response data, for JSON/STIX export
    error: ErrorInfo | None = None  # why the source has no data (ADR-0013)
    cached: bool = False
    fetched_at: datetime


class Request(BaseModel):
    lookup: str  # the function that answers it, e.g. "ip"
    kind: Literal["lookup", "scan"] = "lookup"
    query_tlp: TLP = TLP.GREEN  # OPSEC label of the question, not of the answer


class LookupResult(BaseModel):
    id: str  # UUIDv7; used by the export endpoint
    lookup: str
    ioc: IoC
    request: Request
    findings: list[Finding]  # every finding, whatever its TLP (ADR-0006)
    verdict: Verdict  # aggregated over the findings with data
    tlp: TLP  # most restrictive TLP among the findings with data
    started_at: datetime
    finished_at: datetime
```

**The standard IOC response** (`src/ravn/core/output.py`, ADR-0013) is the wire shape of every
lookup answer — `POST /v1/lookup/{function}`, every MCP tool, and `GET /v1/results/{id}/json`.
It is one envelope around a flat list of objects, **one object per (service, indicator)**:

```python
class LookupEntry(BaseModel):  # the object; the same fields on every object
    service: str  # registry name of the source, e.g. "abuseipdb"
    service_name: str  # display name, e.g. "AbuseIPDB"
    lookup: str  # the function that ran, e.g. "hash"
    kind: Literal["lookup", "scan"]
    ioc: IoC  # the item that was looked up
    result_id: str  # the stored LookupResult this entry belongs to
    status: Literal["ok", "not_found", "error", "timeout", "skipped"]
    verdict: Verdict  # this service's verdict about the indicator
    score: int | None
    facts: list[Fact]
    tags: list[str]
    links: list[str]
    tlp: TLP
    data: dict[str, Any]  # the source's raw payload, unmodified and untrusted
    error: ErrorInfo | None  # the standard error definition when the lookup failed
    cached: bool
    fetched_at: datetime


class ResultSummary(BaseModel):  # the per-indicator headline
    id: str
    ioc: IoC
    query_tlp: TLP
    verdict: Verdict  # the aggregate over the findings with data
    tlp: TLP
    started_at: datetime
    finished_at: datetime


class LookupResponse(BaseModel):  # the envelope
    lookup: str
    kind: Literal["lookup", "scan"]
    targets: int  # how many indicators were looked up (a CIDR block or range expands)
    results: list[ResultSummary]
    entries: list[LookupEntry]  # the flat list: one object per (service, indicator)
```

An indicator asked of five sources appears five times; two hashes asked of the same sources
appear ten times. Because every entry carries its own `service`, `ioc` and `result_id`, entries
from different calls can be concatenated into one list without losing meaning — which is what
MCP clients, LLM agents and bots do with it (§15, §16).

**Notes:**

- **`Request` has no caller context.** The function, its kind and the query TLP are all it holds: there is no platform, guild, channel, user ID or locale ([ADR-0008](adr/0008-remove-chat-interfaces.md)). A *task* may additionally carry an `origin` (platform, channel, thread, message id) so a response subscriber can answer inline where the question came from ([ADR-0020](adr/0020-response-subscribers-with-origin.md)); the origin is a coordinate, never a fetch target.
- **`Fact` carries no translation hint.** `translate_value` is gone. `label` is text Ravn writes; `value` is Ravn's own text or data from the source.
- **`flag(label, value)` returns a `Fact` whose value is `yes` or `no`.** Nothing rewrites or translates it.
- **Errors carry `message`, not `msgid`.** `LookupRefusedError.message` and `IoCError.message` hold the text handed to the caller. A `Finding.error` is an `ErrorInfo` (ADR-0013): `code` is the source's HTTP status when it answered with one, `null` otherwise; `type` classifies the failure; `message` is the caller-readable text.
- `LookupResult.request` is stored with the result, so an export shows the query TLP it was asked under. On the wire the request appears as the summaries' `query_tlp` and the envelope's `kind`.

## 5. Providers

A **provider** wraps one external (or internal) source. Each provider is one module in `src/ravn/providers/` and subclasses `BaseProvider`:

```python
class ExampleProvider(BaseProvider):
    name: ClassVar[str] = "example"  # used in lookups/*.yaml and RAVN_EXAMPLE_*
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4})
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    discloses_query: ClassVar[bool] = False  # True if the source publishes what is queried
    about: ClassVar[str] = ""  # one line for LLM agents: what this source looks up (ADR-0019)
    score_meaning: ClassVar[str] = ""  # what this source's `score` means (ADR-0019)
    rate_limit: ClassVar[RateLimit] = RateLimit(per_minute=60)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=6)
    base_urls: ClassVar[tuple[str, ...]] = ("https://api.example.com/",)

    def is_configured(self) -> bool: ...  # credentials present?
    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding: ...
    async def submit(self, ioc: IoC, params: Mapping[str, Any]) -> Finding: ...  # optional
```

The registry (`providers/__init__.py`) holds: `local_intel`, `attack`, `abuseipdb`, `ipinfo`, `shodan`, `abusech_urlhaus`, `abusech_threatfox`, `abusech_malwarebazaar`, `abusech_yaraify`, `otx`, `misp`, `urlscan`, `urlquery`, `virustotal`, `nvd`, `vulncheck`, `epss`, `cisa_kev` and the eight `c99_*` sources. `RAVN_PROVIDERS_DISABLED` switches individual providers off.

`BaseProvider` supplies:

- **`self.http`.** A shared `httpx.AsyncClient` wrapper that:
  - only allows requests to `base_urls`, which is the SSRF guard (NFR-SEC-02)
  - applies the provider's rate limiter
  - retries on 429/5xx, honouring `Retry-After`
  - enforces the timeout
  - verifies TLS
  - sets the `User-Agent: Ravn/<version>` header
- **`self.sdk_call(call, *args)` / `self.sdk_await(call, *args)`.** The seam for a vendor SDK: both take the rate limiter first, and the timeout and circuit breaker come from `run_lookup()`. They do **not** check `base_urls`, because the SDK does its own transport — only SDKs that call fixed vendor endpoints may use them.
- **Helpers.**
  - `self.finding(...)`, `self.not_found()`, `self.error(message)` and `self.skipped(message)`. These fill in `provider`, `tlp` and `fetched_at`.
  - `self.secret(setting)` for API keys.
  - The module functions `fact(label, value)` and `flag(label, bool)` for facts.
- **`DatasetProvider`.** For downloaded lists (the CISA KEV catalog). It loads and refreshes the data, keeps the previous copy if a refresh fails, and is never cached.
- **Settings access** through `self.settings`. The provider's `RAVN_<NAME>_*` fields are defined in `config.py`.

**Rules:**

- Prefer the vendor's own SDK when it is official, open source, maintained, installable as a wheel and cheap to import; otherwise write a thin `httpx` client ([ADR-0003](adr/0003-sdk-policy.md)). Swapping one for the other touches nothing else. The choice per provider is in [providers.md](providers.md).
- `lookup()` never changes anything at the source. Anything that sends data to a source (scan, upload, report, add) belongs in `submit()`, and only a `kind: scan` function's `submit` list may call it.
- No exception ever reaches the engine. The engine calls `BaseProvider.run_lookup()` / `run_submit()`, which wrap `lookup()` / `submit()` and turn exceptions into a `Finding` with `status="error"` or `"timeout"`. Provider code can therefore let HTTP and parsing errors raise.
- IoC values inserted into URL paths are always percent-encoded (`urllib.parse.quote(value, safe="")`).
- Everything a provider returns in `facts`, `tags` and `raw` is untrusted data.
- The engine calls `provider.run()`, which returns a **list** of findings. Normally that is the one finding from `run_lookup()`. `misp` returns one finding per TLP and `local_intel` one per feed, so each part shows its own TLP label.
- The **local intel store** is exposed as the pseudo-provider `local_intel`, and the ATT&CK knowledge base as `attack`, so tasks list them like any other source.

The full list of sources, with their defaults, is in [providers.md](providers.md).

## 6. Lookups, scans and tasks

Three words, three things ([ADR-0009](adr/0009-endpoint-families.md),
[ADR-0010](adr/0010-async-tasks-and-subscribers.md)):

| Word | What it is | Where it lives |
|---|---|---|
| Lookup function | One question about one indicator | `lookups/*.yaml`, `POST /v1/lookup/{function}` |
| Scan | A lookup that may then submit the indicator | `lookups/*.yaml` with `kind: scan`, `POST /v1/scan/{function}` |
| Task | A background job over a block of text | The `tasks` table, `POST /v1/tasks` |

### The lookup function

A lookup function is a YAML file in `lookups/`. Operators can add or override one through
`RAVN_LOOKUPS_DIR`. It says:

- which IoC types it accepts
- which providers to ask, with optional per-provider parameters
- how to combine their verdicts
- its timeout

The schema is in [configuration.md](configuration.md#lookup-files). Example:
[lookups/ip.yaml](../lookups/ip.yaml). The shipped functions are catalogued in
[commands.md](commands.md).

`GET /v1/lookup/{function}` returns those same fields for one loaded function. The adapter
reads the definition the loader produced and runs nothing, so it stays free of lookup logic
(ADR-0001). A name that is not loaded is a 404.

**Engine flow (`core/engine.py`):**

1. **Parse the input.** Detect, refang and validate the IoC (`core/ioc.py`). Reject private and
   reserved IPs, malformed values and IoC types the function does not accept. For an address
   function, a CIDR block or an `a-b` range expands into up to `RAVN_CIDR_MAX_ADDRESSES`
   targets. Input errors become a 422 response.
2. **Check the function.** An unknown name is a 404; the adapter resolves it before the engine
   runs. There is no access check (§7).
3. **Apply query OPSEC.** If `query_tlp` is AMBER or higher, a scan is refused (403), and
   providers with `discloses_query: true` are skipped (§9.2, item 3).
4. **Fan out.** Run every configured provider concurrently (`asyncio.wait`, bounded by the function's overall timeout). Each call goes through
   the cache, then the circuit breaker, then the rate limiter, then the provider, and has its
   own timeout. The function also has an overall timeout.
5. **Scan only when nothing was found.** A scan runs its lookup function's providers first; if
   any of them answered with status `ok`, nothing is submitted. Otherwise every `submit`
   provider is asked and its finding is appended to the same result.
6. **Aggregate** the verdict with the function's strategy:
   - `worst` (default): the most severe verdict any provider gave.
   - `weighted`: providers weighted by the factors in the file.
7. **Label the result** with the most restrictive TLP among the findings with data (§9.2), and
   build the `LookupResult`.
8. **Store the result** for export (§8), then **return** it as JSON.

### The task

`POST /v1/tasks` takes a block of text and returns a UUIDv4 immediately (`core/jobs.py`):

1. **Plan.** Extract and deduplicate the indicators (`extract_iocs`), cap them at
   `RAVN_TASK_MAX_IOCS`, and map each type to the function that accepts it
   (`LookupSet.function_for`). An indicator no function accepts is recorded as `unsupported`,
   with the reason; indicators past the cap are counted as `skipped`.
2. **Persist and schedule.** The task is stored as `queued`, an event is appended, and the job
   runs as an asyncio task.
3. **Run.** Up to three lookups at a time — hash targets one after another first, so the sibling hashes of one file share one result. Each target moves `pending` → `running` → one of
   `finished`, `unsupported`, `failed`, and each transition updates the task row and appends an
   event, so a poller sees progress rather than a final state.
4. **Finish.** The task becomes `finished` (or `failed`, with a message that names no internal
   detail), the closing event is appended, and the task document is published to the
   subscribers the request named. The document includes the request's `origin` when there is
   one, and the app-bot subscriber kinds (`slack_app`, `mattermost_app`, `teams_app`,
   `discord_app`) answer inline at that origin — a reply to the message the question came from —
   with the raw task JSON as the payload for now (ADR-0020).

`POST /v1/scan/{function}` creates the same kind of task, with `kind: scan` and one target
([ADR-0011](adr/0011-scans-are-tasks.md)). The engine runs the lookup pass and, when no source
had a report, the submit pass; the task finishes when the submission is accepted, and the
vendor's own scan id and link are in the finding. A scan is validated before its task exists,
so a refused query (403) or a bad indicator (422) never leaves a task behind.

**Identity.** `Job.id` and `Target.id` are UUIDv4s, and every event refers to a target by
`target_id`. Nothing in a task is identified by its position: an event stays meaningful on its
own, whatever happens to the list it indexes.

The event log is the read side: `GET /v1/tasks/{id}/events?after=N&wait=S` replays it and can
long-poll. The log lives in Redis when `RAVN_REDIS_URL` is set — one list per task under
`<RAVN_REDIS_KEY_PREFIX>:events:<task id>`, with `seq` as the list position
([ADR-0015](adr/0015-redis-event-log.md)) — so it survives a restart and shares the reply
cache's client; without Redis it falls back to the `task_events` SQLite table. A WebSocket
stream over the same entries is on the TODO list; nothing about the storage would change.

A task does not survive a restart: it runs in the process that accepted it, and an interrupted
one stays `running` until it is purged with the rest of the retention window.

## 7. Access

[ADR-0006](adr/0006-open-access.md) records this decision: **Ravn has no access control of its own.** Everyone who holds the token may run every task and sees every finding, whatever its TLP.

- **One bearer token.** `RAVN_API_TOKEN`, compared in constant time. When it is not set, every `/v1` call is refused with 401.
- **The token is the whole boundary.** Who holds it is decided outside Ravn.
- **MCP is behind the same token.** `/mcp` compares the same credential in the same way and answers 401 without it (§15). An MCP client sends it as `Authorization: Bearer …`, so an MCP caller sees exactly what a REST caller sees.
- **Every task run is logged at NOTICE:** task, IoC type, verdict and result ID. The IoC value itself is logged only at INFO. An MCP tool call goes through the engine, so it logs the same line.

An audit log is on the TODO list.

## 8. Storage

Ravn keeps its state in one SQLite database (`/data/ravn.sqlite3`, WAL mode) and in Redis:

| Table | Columns | Purpose | Retention |
|---|---|---|---|
| `cache` | `key`, `value`, `expires_at` | Provider responses, keyed by provider + IoC + params | Per provider `cache_ttl` |
| `results` | `id`, `created_at`, `payload` | Stored `LookupResult`s for export, each holding the entire original source responses | `RAVN_RESULT_RETENTION` (default 24 h) |
| `tasks` | `id`, `created_at`, `updated_at`, `state`, `payload` | Asynchronous tasks and their progress | `RAVN_RESULT_RETENTION` (default 24 h) |
| `task_events` | `task_id`, `seq`, `at`, `kind`, `payload` | The append-only event log — the fallback backend when Redis is not set (ADR-0015) | `RAVN_RESULT_RETENTION` (default 24 h) |
| `intel_indicators` | feed, IoC type, value, TLP, verdict, label, source ref, validity | Indicators from TAXII, MISP feeds and imports, each with its TLP, source and validity | `valid_until`, or the feed's `max_age` (default 90 days) |
| `intel_objects` | feed, id, type, external ID, name, TLP, payload | Other STIX objects, e.g. the ATT&CK knowledge base | Replaced on every sync |
| `feed_state` | name, last sync, cursor, object count, last error | Last sync time, `added_after` cursor, counts, last error per feed | Kept |

In Redis (one shared client, key prefix `RAVN_REDIS_KEY_PREFIX`):

| Key | Type | Purpose | Retention |
|---|---|---|---|
| `<prefix>:events:<task id>` | list | The append-only event log a subscriber reads, when Redis is set (`seq` = list position, ADR-0015); otherwise the log is the `task_events` table above | Key expiry = `RAVN_RESULT_RETENTION`, refreshed on every append; dropped when the task is purged |
| `<prefix>:reply:<kind>:<function>:<ioc type>:<ioc value>` | list | The reply's manifest: the queried provider names in lookup order (ADR-0016) | The reply's TTL |
| `<prefix>:reply:…:<provider>` | string | One queried provider's findings of that reply, as JSON (ADR-0016) | The reply's TTL |
| `<prefix>:idx:<hash type>:<hash value>` | set | Provider keys of replies that mentioned this hash | The reply's TTL |

- **There are no user preferences.** `user_prefs` was dropped with the chat interfaces ([ADR-0008](adr/0008-remove-chat-interfaces.md)).
- **The results schema is replaced, not migrated.** A database from an older version is detected by `PRAGMA user_version` and its `results` (and `cache`) tables are dropped and recreated at startup: the payload shape changed when `TaskResult.task` became `LookupResult.lookup` (version 2) and again when `Finding.error` became an `ErrorInfo` object (version 3, ADR-0013). Results and cache rows only live for their retention/TTL anyway.
- Cache keys never include the caller, so everyone shares the cache. Cached findings keep their TLP label.

**The reply cache lives in Redis, not SQLite** ([ADR-0014](adr/0014-redis-reply-cache.md), FR-ENG-14), split into **one key per queried provider** with the reply key as an ordered manifest ([ADR-0016](adr/0016-reply-cache-per-provider-keys.md)): when `RAVN_REDIS_URL` is set, the engine caches every *lookup* reply — the set of findings one function produced for one indicator — under `<RAVN_REDIS_KEY_PREFIX>:reply:lookup:<function>:<ioc type>:<ioc value>:<provider>`, with a Redis expiry as TTL: `RAVN_CACHE_TTL` (default 72 h) when a source answered (`ok`/`not_found`), `RAVN_CACHE_ERROR_TTL` (default 5 m) when the lookup failed. Every hash a source reported in the reply is added to the lookup index `<prefix>:idx:<hash type>:<hash value>` (a Redis set of provider keys), so a hash that was only ever seen inside a reply can still be answered from the cache. Scans are never reply-cached (ADR-0010). Redis keys expire on their own, so housekeeping does not touch them; a Redis outage degrades to cache misses, never to failed lookups. A request with `no_cache: true` bypasses the caches for that call.

**The task event log lives in Redis too when `RAVN_REDIS_URL` is set** ([ADR-0015](adr/0015-redis-event-log.md)): one list per task, so `GET /v1/tasks/{id}/events` replays the same events across a restart. Without `RAVN_REDIS_URL` the log falls back to the `task_events` table. A Redis outage degrades (WARNING, empty page), never the task itself.

**Stored payloads are whole; the output is trimmed** ([ADR-0017](adr/0017-store-the-whole-response-trim-at-the-output.md)): providers put the entire original source response into the finding's `raw`, so stored results and both caches keep it, and only the `data` field of an output entry is capped (`trim_data` in `core/output.py`: 12 levels, 100 items per list/object, 4096 chars per string).

## 9. Traffic Light Protocol (TLP)

### 9.1 What TLP is

The **Traffic Light Protocol** (TLP 2.0, maintained by FIRST) is a label that tells the recipient how far a piece of information may be shared. The CTI community uses it everywhere: MISP events, STIX objects, threat reports and sharing groups.

| Label | May be shared with |
|---|---|
| **TLP:RED** | Only the people it was given to. No further sharing. |
| **TLP:AMBER+STRICT** | Only the recipient's own organisation. |
| **TLP:AMBER** | The recipient's organisation and its clients, on a need-to-know basis. |
| **TLP:GREEN** | The wider community (e.g. other HackITGuys channels and partner groups), but not publicly. |
| **TLP:CLEAR** | Anyone. No restriction. |

The labels are ordered: CLEAR < GREEN < AMBER < AMBER+STRICT < RED. TLP 1.0 used **WHITE**, which Ravn treats as **CLEAR**.

### 9.2 How Ravn uses TLP

`intel/tlp.py` defines one `TLP` enum with that ordering. Every `Finding` and every stored indicator carries a TLP. Ravn **labels** information with TLP but does **not filter** it: the analysts using Ravn may see everything, including TLP:RED ([ADR-0006](adr/0006-open-access.md)). The label tells them how far they may share it.

1. **Source labels.** Every result is labelled where it comes from:
   - Public OSINT sources default to **CLEAR**.
   - Sources whose licence terms restrict redistribution default to **GREEN** or **AMBER**.
   - Internal systems and personal data default to **AMBER** or **AMBER+STRICT**.
   - Data imported from MISP, STIX or TAXII **keeps its own markings**. If an object has several markings, the most restrictive one applies.
   - Defaults are listed per source in [providers.md](providers.md) and can be overridden with `RAVN_<PROVIDER>_TLP`.
2. **Result label.** Every finding is returned, with its own TLP. The result as a whole is labelled in `LookupResult.tlp` with the most restrictive TLP among its findings with data (for example TLP:RED if one MISP event is RED). Rows without data (no data, not configured, error, timeout) carry no source information and do not count.
3. **Query OPSEC.** The caller can label the *question* itself with the `tlp` field of `POST /v1/lookup/{function}`, `POST /v1/scan/{function}` or `POST /v1/tasks`, e.g. `{"value": "example.com", "tlp": "amber"}`. The default comes from `RAVN_DEFAULT_QUERY_TLP` (`green`). For a query labelled AMBER or higher:
   - Scans are refused: `POST /v1/scan/{function}` answers 403.
   - Lookup providers with `discloses_query: true` are skipped.

   This stops an indicator from an ongoing investigation being leaked to a service where the adversary might see it.
4. **Exports.**
   - STIX 2.1 bundles get the standard TLP marking-definition objects (TLP 2.0, or TLP 1.0 for older consumers).
   - MISP exports get `tlp:*` tags (`tlp:clear`, `tlp:green`, `tlp:amber`, `tlp:amber+strict`, `tlp:red`).

### 9.3 Mappings

| Source format | Mapping |
|---|---|
| STIX 2.1 TLP 2.0 marking-definitions | 1:1 |
| STIX 2.1 TLP 1.0 marking-definitions | WHITE→CLEAR, GREEN, AMBER, RED |
| MISP tags | `tlp:clear`/`tlp:white`→CLEAR, `tlp:green`, `tlp:amber`, `tlp:amber+strict`, `tlp:red` |
| Unmarked imported data | The feed's `default_tlp` |

The marking-definition object IDs are constants in `intel/tlp.py`. They come from the published OASIS and FIRST definitions and are never typed in by hand elsewhere.

## 10. Threat-intel formats and the local intel store

[ADR-0004](adr/0004-stix-taxii-misp-intel-store.md) records this decision. [ADR-0008](adr/0008-remove-chat-interfaces.md) leaves this section untouched.

- **STIX 2.1** (`intel/stix.py`, built on OASIS `stix2`):
  - **Import.** Bundles become `intel_indicators` and `intel_objects`. Simple equality patterns are matched against IoCs (e.g. `[ipv4-addr:value = '…']`, `[file:hashes.'SHA-256' = '…']`). More complex patterns are stored and displayed but not matched.
  - **Export.** A task result becomes a bundle containing:
    - SCOs for the IoCs
    - an `indicator` when the verdict is malicious or suspicious
    - one `note` per provider summary
    - a Ravn `identity`
    - TLP markings
- **TAXII 2.1** (`intel/taxii.py`, built on OASIS `taxii2-client`):
  - Discovers the server, its API roots and collections.
  - Polls each configured collection with `added_after`, and pages through results.
  - The cursor is stored in `feed_state`.
  - The MITRE ATT&CK TAXII server is the example feed. It loads the ATT&CK knowledge base the `attack` provider answers from; no lookup function accepts an ATT&CK ID today ([ADR-0009](adr/0009-endpoint-families.md)).
- **MISP** (`intel/misp.py`, the MISP REST API over httpx; see [ADR-0005](adr/0005-misp-over-rest.md)):
  - **API:** attribute search, used by every shipped lookup function; adding events and sightings (submit) is not implemented yet (FR-INT-05).
  - **Feeds:** MISP feed format, i.e. `manifest.json` plus event files.
  - **Export:** `GET /v1/results/{id}/misp` writes a native MISP event, `…/stix` a STIX bundle. Conversion between the two formats with misp-stix is not implemented yet.
- **Import limits.** A bundle or MISP event taken into the store is bounded by `RAVN_IMPORT_MAX_BYTES` (default 5 MiB), `RAVN_IMPORT_MAX_OBJECTS` (default 10 000) and a JSON nesting depth of 64.
- **Lookups check the store first,** through the `local_intel` provider. A match is shown as "seen in feed *X*", with that feed's TLP.

## 11. Rendering and i18n (removed)

Removed by [ADR-0008](adr/0008-remove-chat-interfaces.md): there is no text renderer and no translation layer. Ravn returns `LookupResult` and `Job` JSON, and the data from each source is returned as received.

## 12. Security model

| Threat | Control |
|---|---|
| **Leaked API keys** | Keys come from env or `/run/secrets` only. A log filter redacts every configured secret value. Error responses carry no request details |
| **SSRF:** Ravn made to fetch internal or attacker URLs | Ravn never fetches a user-supplied URL or host. `BaseProvider.http` only talks to the provider's `base_urls` |
| **Untrusted data** in responses | Everything a source or an import returns is untrusted: values are length-limited, never interpreted as markup or instructions, and returned as JSON. The API sends `X-Content-Type-Options: nosniff` and `Cache-Control: no-store` |
| **TLP leaks** | Ravn shows every finding to everyone who holds the token (ADR-0006), so the boundary is `RAVN_API_TOKEN`. Every result carries its TLP label |
| **Configuration disclosure** | The unauthenticated endpoints return timings and status only. Which sources exist, whether they are configured, their quota and their errors stay on `GET /providers`, which needs the token (§14) |
| **OPSEC leaks** to public scan services | Lookup and scan are separate endpoints. Query TLP refuses a scan. urlscan submissions default to `private` |
| **Unwanted callers** (a leaked API token) | The API refuses every call without `RAVN_API_TOKEN` and compares the token in constant time. Rotate the token by changing the secret and restarting |
| **Malicious import files** (huge, deeply nested) | Size, object-count and depth limits; strict schema validation |
| **Quota exhaustion and DoS** | Per-provider rate limiter and circuit breaker; caching; a task capped at `RAVN_TASK_MAX_IOCS` and at three concurrent lookups; a CIDR block capped at `RAVN_CIDR_MAX_ADDRESSES` |
| **Supply chain** | `uv.lock` with hashes; wheels-only installs; images pinned by digest; Renovate for updates |
| **Container breakout surface** | Non-root user; read-only root filesystem (writes go only to `/data` and `/tmp`); no shell needed at runtime |

## 13. Logging

Ravn uses the eight RFC 5424 severity levels. Python's built-in levels are extended with EMERGENCY, ALERT and NOTICE.

| Level | Name | Python value | Used for |
|---|---|---|---|
| 0 | EMERGENCY | 70 | Ravn cannot run at all |
| 1 | ALERT | 60 | Immediate action needed |
| 2 | CRITICAL | 50 | A component has failed (e.g. the store is unreadable) |
| 3 | ERROR | 40 | A request or feed sync failed |
| 4 | WARNING | 30 | Degraded: provider circuit open, quota nearly used up |
| 5 | **NOTICE** (default) | 25 | Normal but significant: start/stop, task runs, feed syncs |
| 6 | INFO | 20 | Details: provider calls, cache hits, IoC values |
| 7 | DEBUG | 10 | Everything else |

- `RAVN_LOG_LEVEL` takes a number (`0`–`7`) or a name. Messages at the chosen level and every more severe level are logged. The default is **NOTICE**.
- **Log file** (`RAVN_LOG_FILE`): JSONL, one JSON object per line, rotated by size. Fields: `ts` (RFC 3339 UTC), `level`, `severity` (0–7), `logger`, `msg`, plus structured extras (`task`, `provider`, `result_id`, `duration_ms`, …).
- **stdout:** human-readable text by default; `RAVN_LOG_STDOUT_FORMAT=json` switches it to the same JSONL format.

## 14. Health, provider status and reachability

Four read-only endpoints report on the program. None of them returns a secret value, and the ones that need no token return no configuration either.

| Endpoint | Token | Answers |
|---|---|---|
| `GET /healthz` | no | The process is alive |
| `GET /readyz` | no | The database answers; 503 when it does not |
| `GET /health` | no | Program status and a lean reachability summary: last check, per-endpoint status and round trip. 503 only when the database is unreachable |
| `GET /providers` | yes | The provider inventory: state, reason, limits, circuit breaker and last call |

**The inventory** (`GET /providers`) covers every provider in the registry (`providers/PROVIDERS`), whether or not it is built, so a switched-off source does not simply disappear. Per provider it reports:

- `state`: `ready`, or `disabled` when the source cannot run at all: switched off in `RAVN_PROVIDERS_DISABLED`, or built without the credential or URL it needs
- `reason`: why it is disabled, naming the `RAVN_*` variable to set; null when it is ready
- `ioc_types`, `lookup`, `submit`, `free_tier`, `discloses_query`
- `tlp`: the label its findings carry, after any `RAVN_<NAME>_TLP` override
- `rate_limit` and `remaining_today`: the documented limits and what is left of the daily quota
- `circuit`: `closed`, `open` or `half-open`
- `last_call`: status, duration and time of the last call that actually reached the source (`BaseProvider.last_call`). Cache hits and skips do not touch it

That is configuration state, so it sits behind the token. `GET /health` is open and carries none of it: no provider names, no `state`, no `reason`, no quota. A caller without the token learns the timings and the status of the program, nothing about which sources are set up.

**The reachability check** (`health.HealthChecker`) opens a TCP connection to every endpoint a provider declares in `base_urls` and times it, DNS and handshake included. Endpoints are deduplicated, so the four abuse.ch providers are one probe and the eight c99.nl ones another. That is deliberate:

- **No credential is used and no indicator is sent.** A probe costs nothing against a quota, so a credit-metered source such as c99.nl is not charged for being watched.
- **Only declared hosts are probed.** The targets come from the provider classes, never from a request, so NFR-SEC-02 holds: Ravn does not fetch a user-supplied URL. Providers that only use a vendor SDK declare `base_urls` for this purpose.
- **It measures reachability, not correctness.** A source that answers 401 still looks reachable; `last_call` on `/providers` and the finding's status are what tell you the credential is wrong.

The endpoint names in the answer are the hosts that were probed, which is what makes a failed probe actionable. They are the hosts the sources document, not configuration.

```json
{
  "status": "ok", "version": "0.1.0",
  "started_at": "2026-01-01T09:00:00Z", "uptime_seconds": 3600.0,
  "database": "ok",
  "probes": {
    "enabled": true, "interval_seconds": 300.0, "timeout_seconds": 3.0,
    "last_check": "2026-01-01T10:00:00Z",
    "endpoints": [
      {"endpoint": "api.abuseipdb.com:443", "status": "ok", "latency_ms": 41.2,
       "checked_at": "2026-01-01T10:00:00Z"},
      {"endpoint": "mb-api.abuse.ch:443", "status": "failed", "latency_ms": 3000.1,
       "checked_at": "2026-01-01T10:00:00Z"}
    ]
  }
}
```

`GET /health` reports `status`:

| Status | Meaning | HTTP |
|---|---|---|
| `ok` | The database answers and every endpoint a ready provider needs is reachable | 200 |
| `degraded` | The database answers, but an endpoint a ready provider needs did not answer | 200 |
| `unknown` | No check has run yet (just started), so reachability is unknown | 200 |
| `failing` | The database is unreachable | 503 |

An unreachable endpoint of a disabled provider is reported but does not degrade the status. Only `failing` answers 503: a third-party source being briefly unreachable must not restart the container. `degraded` is worked out from the endpoints the enabled providers need, but `/health` does not name the provider concerned; `/providers` does.

## 15. MCP over Streamable HTTP

[ADR-0012](adr/0012-mcp-streamable-http.md) adds MCP as the second adapter. It answers the same
question the REST API answers, in the protocol assistants speak.

- **Where it lives.** `/mcp` on the same app and the same port as `/v1` (`adapters/mcp.py`). One
  process, one `RAVN_API_TOKEN`, no second service to deploy or watch.
- **What it offers.** One tool per loaded **lookup function**, named `lookup_<function>`. The tools
  are built from `lookups/*.yaml` at startup, so an operator's function in `RAVN_LOOKUPS_DIR` is a
  tool on the next start. Each tool takes `value` and the optional `tlp` and `no_cache` fields,
  the same fields `POST /v1/lookup/{function}` takes.
- **How it runs.** A tool call builds a `Request`, parses the indicator through
  `Engine.targets()` and awaits `Engine.run_targets()`. It is the same engine, so it gets the same
  OPSEC check, cache, rate limits, timeouts and providers, and it writes and stores a
  `LookupResult` like any other call (FR-IF-06). A CIDR block or a range expands the same way.
- **What it returns.** The **agent dataset** (ADR-0019): the standard response's envelope —
  `lookup`, `kind`, `targets`, per-target `results` summaries — whose `entries` are
  `AgentEntry` objects (`core/agent.py`): the standard entry fields (ADR-0013, §4), but with
  duplicated values removed (`facts` by label+value, `tags`, `links`) and one added `context`
  block per entry — the provider's `about` line (what its lookup does), the shared
  `verdict_meaning` (malicious > suspicious > harmless > unknown, and how the aggregate verdict
  is computed) and the provider's `score_meaning` (what its 0–100 score means). Composing
  answers from that data is the model's job; Ravn supplies data and reading instructions only.
  The REST lookup keeps returning the standard `LookupResponse` (ADR-0013); only `/mcp` answers
  with the dataset.
- **How it reports progress.** While the sources answer, each finding is streamed to the caller
  as a `notifications/progress` message carrying one `AgentEvent` (the entry without `result_id`,
  which is minted when the result is stored). The engine exposes this through
  `Engine.run_targets(..., on_finding=...)`, awaited per finding in completion order inside the
  same overall timeout; the MCP adapter turns each finding into an event and reports it through
  the SDK's `Context.report_progress`. A client that sent no progress token gets no
  notifications and the same final result. MCP answers are cached and stored like any lookup but
  are **never published to a subscriber** — only tasks publish (ADR-0010) — and
  `no_cache: true` bypasses the caches for that call (FR-ENG-14). The entry shape:

  ```json
  {
    "lookup": "ip",
    "kind": "lookup",
    "targets": 1,
    "results": [
      {"id": "019a…", "ioc": {"type": "ipv4", "value": "8.8.8.8", "original": "8.8.8.8"},
       "query_tlp": "green", "verdict": "malicious", "tlp": "clear",
       "started_at": "…", "finished_at": "…"}
    ],
    "entries": [
      {"service": "abuseipdb", "service_name": "AbuseIPDB", "lookup": "ip", "kind": "lookup",
       "ioc": {"type": "ipv4", "value": "8.8.8.8", "original": "8.8.8.8"}, "result_id": "019a…",
       "status": "ok", "verdict": "malicious", "score": 100, "facts": [], "tags": [],
       "links": [], "tlp": "clear",
       "data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 100},
       "error": null, "cached": false, "fetched_at": "…"},
      {"service": "shodan", "service_name": "Shodan", "lookup": "ip", "kind": "lookup",
       "ioc": {"type": "ipv4", "value": "8.8.8.8", "original": "8.8.8.8"}, "result_id": "019a…",
       "status": "skipped", "verdict": "unknown", "score": null, "facts": [], "tags": [],
       "links": [], "tlp": "clear", "data": {},
       "error": {"code": null, "type": "not_configured",
                 "message": "not configured: set RAVN_SHODAN_API_KEY"},
       "cached": false, "fetched_at": "…"}
    ]
  }
  ```

  Every entry has the same fields plus `context` (`about`, `verdict_meaning`, `score_meaning`,
  ADR-0019). `data` is what the source sent, unmodified and untrusted
  (§12); an entry whose lookup failed carries the standard error definition in `error` —
  `code` is the source's HTTP status when it answered with one (`null` otherwise), `type` one
  `ErrorType`, `message` the caller-readable text.
- **Errors are tool errors.** An invalid indicator, a private address, a block past
  `RAVN_CIDR_MAX_ADDRESSES` or an unknown `tlp` comes back as a tool error carrying the text the
  REST API would put in its 422.
- **Scans and tasks are not tools.** A scan is a task ([ADR-0011](adr/0011-scans-are-tasks.md)),
  and a tool call is answered before it returns. An assistant that must submit an indicator uses
  `POST /v1/scan/{function}`.
- **The transport is Streamable HTTP** with a session per client, supplied by the `mcp` SDK
  ([ADR-0003](adr/0003-sdk-policy.md)). DNS-rebinding protection is off: it would admit only
  `localhost`, and Ravn binds `RAVN_API_HOST` behind a proxy. The token is the boundary (§7).
- **Nothing about it is in the OpenAPI schema.** An MCP client discovers the tools through
  `tools/list`, which is `GET /v1/lookups` for the lookup family.

## 16. The standard IOC response

[ADR-0013](adr/0013-standard-ioc-response.md) fixes one JSON structure for every answer about an
indicator (FR-OUT-07). The three surfaces that produce one are:

| Surface | Produces |
|---|---|
| `POST /v1/lookup/{function}` | The `LookupResponse` for the call, in the 200 body |
| `lookup_<function>` (MCP tool) | The same `LookupResponse` as the tool's JSON result |
| `GET /v1/results/{id}/json` | The same `LookupResponse` rebuilt from the stored result |

All three are built by one function, `ravn.core.output.response_of()`, so a lookup answer and the
retrieval of its stored data are byte-for-byte the same structure. `entries` is the flat list of
(service, indicator) objects; a consumer that only needs the per-source answers iterates it
directly, and one that needs the headline reads `results` (aggregate verdict, TLP, result id).
Scans answer with a task (ADR-0011); their results are read the same way through
`GET /v1/results/{id}/json` once the task's `target_finished` event carries the `result_id`.
