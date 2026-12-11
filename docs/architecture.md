# Architecture

This document describes how Ravn is built. Read it before changing any code. Requirements IDs (FR-…, NFR-…) refer to [requirements.md](requirements.md).

Ravn is an **API-only** service. [ADR-0007](adr/0007-api-first-scope.md) made the FastAPI app the product, and [ADR-0008](adr/0008-remove-chat-interfaces.md) removed the chat interfaces, the CLI, MCP and i18n.

## 1. Overview

Ravn keeps the **ports-and-adapters** design of [ADR-0001](adr/0001-ports-and-adapters.md), with one adapter left:

- **The core holds all logic.** That covers TLP, tasks, providers, the intel store and caching.
- **`adapters/api.py` is the only adapter.** It turns an HTTP request into a `Request` and returns a `TaskResult` as JSON. It contains no task logic.

```
HTTP client (bearer token, RAVN_API_TOKEN)
        │
        │  POST /v1/tasks/{task}  {"value": "…", "tlp": "green"}
        ▼
  Request{task, query_tlp}
        │
  OPSEC check (query TLP) ── NOTICE log line
        │
  Task engine (tasks/*.yaml: IoC types → providers, verdict strategy)
        │  asyncio.gather, one timeout per provider
  Local intel store ─┬─ Provider registry ── TTL cache ── rate limiter ── circuit breaker
  (STIX/TAXII/MISP)  │                       │
                     └─ Providers (one module each: lookup() / submit() → Finding{tlp, …})
        │
  Result TLP label → TaskResult (JSON) → GET /v1/results/{id}/{stix|misp}
```

## 2. Runtime model

- **One process, one asyncio event loop.** The console script `ravn` (→ `src/ravn/__main__.py:main`) starts four jobs:
  - **uvicorn**, serving the FastAPI app on `RAVN_API_HOST` / `RAVN_API_PORT`
  - the **feed poller** (`feeds.run_forever`)
  - **housekeeping**, which every hour purges expired cache rows and expired results
  - the **reachability check** (`health.run_forever`), which every `RAVN_HEALTH_CHECK_INTERVAL` probes every provider endpoint and feeds `GET /health` (§14)
- **`python -m ravn` is equivalent.** There are no subcommands: `run`, `lookup`, `feeds sync`, `check-config` and `i18n` are gone ([ADR-0008](adr/0008-remove-chat-interfaces.md)).
- **`ravn --check`** validates the environment, the task files and `feeds.yaml`, prints a one-line summary and exits; it exits non-zero on a configuration error. This is what CI runs.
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
    ioc.py               detect / refang / normalise / validate / defang / extract
    models.py            IoC, Fact, Finding, TaskResult, Request, Verdict
    engine.py            runs a task: OPSEC → providers → verdict → result TLP
    tasks.py             loads and validates tasks/*.yaml
    cache.py             TTL cache (SQLite)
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
    api.py               FastAPI (REST, health, metrics) — the only adapter
tasks/*.yaml             built-in task definitions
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
    error: str | None = None  # why the source has no data
    cached: bool = False
    fetched_at: datetime


class Request(BaseModel):
    task: str
    query_tlp: TLP = TLP.GREEN  # OPSEC label of the question, not of the answer


class TaskResult(BaseModel):
    id: str  # UUIDv7; used by the export endpoint
    task: str
    ioc: IoC
    request: Request
    findings: list[Finding]  # every finding, whatever its TLP (ADR-0006)
    verdict: Verdict  # aggregated over the findings with data
    tlp: TLP  # most restrictive TLP among the findings with data
    started_at: datetime
    finished_at: datetime
```

**Notes:**

- **`Request` has no caller context.** The task and the query TLP are all it holds: there is no platform, guild, channel, user ID or locale ([ADR-0008](adr/0008-remove-chat-interfaces.md)).
- **`Fact` carries no translation hint.** `translate_value` is gone. `label` is text Ravn writes; `value` is Ravn's own text or data from the source.
- **`flag(label, value)` returns a `Fact` whose value is `yes` or `no`.** Nothing rewrites or translates it.
- **Errors carry `message`, not `msgid`.** `TaskRefusedError.message` and `IoCError.message` hold the text handed to the caller.
- `TaskResult.request` is stored with the result, so an export shows the query TLP it was asked under.

## 5. Providers

A **provider** wraps one external (or internal) source. Each provider is one module in `src/ravn/providers/` and subclasses `BaseProvider`:

```python
class ExampleProvider(BaseProvider):
    name: ClassVar[str] = "example"  # used in tasks/*.yaml and RAVN_EXAMPLE_*
    ioc_types: ClassVar[frozenset[IoCType]] = frozenset({IoCType.IPV4})
    default_tlp: ClassVar[TLP] = TLP.CLEAR
    discloses_query: ClassVar[bool] = False  # True if the source publishes what is queried
    rate_limit: ClassVar[RateLimit] = RateLimit(per_minute=60)
    cache_ttl: ClassVar[timedelta] = timedelta(hours=6)
    base_urls: ClassVar[tuple[str, ...]] = ("https://api.example.com/",)

    def is_configured(self) -> bool: ...  # credentials present?
    async def lookup(self, ioc: IoC, params: Mapping[str, Any]) -> Finding: ...
    async def submit(self, ioc: IoC, params: Mapping[str, Any]) -> Finding: ...  # optional
```

The registry (`providers/__init__.py`) holds: `local_intel`, `attack`, `abuseipdb`, `ipinfo`, `shodan`, `abusech_urlhaus`, `abusech_threatfox`, `abusech_malwarebazaar`, `abusech_yaraify`, `otx`, `misp`, `urlscan`, `virustotal`, `nvd`, `vulncheck`, `epss` and `cisa_kev`. `RAVN_PROVIDERS_DISABLED` switches individual providers off.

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
- `lookup()` never changes anything at the source. Anything that sends data to a source (scan, upload, report, add) belongs in `submit()`, and only `kind: submit` tasks may call it.
- No exception ever reaches the engine. The engine calls `BaseProvider.run_lookup()` / `run_submit()`, which wrap `lookup()` / `submit()` and turn exceptions into a `Finding` with `status="error"` or `"timeout"`. Provider code can therefore let HTTP and parsing errors raise.
- IoC values inserted into URL paths are always percent-encoded (`urllib.parse.quote(value, safe="")`).
- Everything a provider returns in `facts`, `tags` and `raw` is untrusted data.
- The engine calls `provider.run()`, which returns a **list** of findings. Normally that is the one finding from `run_lookup()`. `misp` returns one finding per TLP and `local_intel` one per feed, so each part shows its own TLP label.
- The **local intel store** is exposed as the pseudo-provider `local_intel`, and the ATT&CK knowledge base as `attack`, so tasks list them like any other source.

The full list of sources, with their defaults, is in [providers.md](providers.md).

## 6. Tasks

A **task** is a YAML file in `tasks/`. Operators can add or override tasks through `RAVN_TASKS_DIR`. A task says:

- which IoC types it accepts
- which providers to ask, with optional per-provider parameters
- how to combine their verdicts
- its timeout
- whether it is a `lookup` or a `submit` task

The schema is in [configuration.md](configuration.md#task-files). Example: [tasks/enrich-ip.yaml](../tasks/enrich-ip.yaml). The tasks themselves are catalogued in [commands.md](commands.md).

`GET /v1/tasks/{task}` returns those same fields for one loaded task. The adapter reads the task the loader produced and runs nothing, so it stays free of task logic (ADR-0001). A name that is not loaded is a 404; running a name that is not loaded is the 403 in step 2 below.

**Engine flow (`core/engine.py`):**

1. **Parse the input.** Detect, refang and validate the IoC (`core/ioc.py`). Reject private and reserved IPs, malformed values and IoC types the task does not accept. Input errors become a 422 response.
2. **Check the task.** Refuse unknown tasks with a 403 response. There is no access check (§7).
3. **Apply query OPSEC.** If `query_tlp` is AMBER or higher, a `submit` task is refused, and providers with `discloses_query: true` are skipped (§9.2, item 3).
4. **Fan out.** Run every configured provider through `asyncio.gather`. Each call goes through the cache, then the circuit breaker, then the rate limiter, then the provider, and has its own timeout. The task also has an overall timeout.
5. **Aggregate** the verdict with the task's strategy:
   - `worst` (default): the most severe verdict any provider gave.
   - `weighted`: providers weighted by the factors in the task file.
6. **Label the result** with the most restrictive TLP among the findings with data (§9.2), and build the `TaskResult`.
7. **Store the result** for export (§8).
8. **Return** the `TaskResult` as JSON.

`POST /v1/extract` runs the same engine: it extracts every IoC from the text (up to `RAVN_EXTRACT_MAX_IOCS`), runs the matching task for each, and returns the results with a count of the skipped IoCs and a list of the unsupported ones.

## 7. Access

[ADR-0006](adr/0006-open-access.md) records this decision: **Ravn has no access control of its own.** Everyone who holds the token may run every task and sees every finding, whatever its TLP.

- **One bearer token.** `RAVN_API_TOKEN`, compared in constant time. When it is not set, every `/v1` call is refused with 401.
- **The token is the whole boundary.** Who holds it is decided outside Ravn.
- **Every task run is logged at NOTICE:** task, IoC type, verdict and result ID. The IoC value itself is logged only at INFO.

An audit log is on the TODO list.

## 8. Storage

Ravn keeps everything in one SQLite database (`/data/ravn.sqlite3`, WAL mode):

| Table | Columns | Purpose | Retention |
|---|---|---|---|
| `cache` | `key`, `value`, `expires_at` | Provider responses, keyed by provider + IoC + params | Per provider `cache_ttl` |
| `results` | `id`, `created_at`, `payload` | Stored `TaskResult`s for export | `RAVN_RESULT_RETENTION` (default 24 h) |
| `intel_indicators` | feed, IoC type, value, TLP, verdict, label, source ref, validity | Indicators from TAXII, MISP feeds and imports, each with its TLP, source and validity | `valid_until`, or the feed's `max_age` (default 90 days) |
| `intel_objects` | feed, id, type, external ID, name, TLP, payload | Other STIX objects, e.g. the ATT&CK knowledge base | Replaced on every sync |
| `feed_state` | name, last sync, cursor, object count, last error | Last sync time, `added_after` cursor, counts, last error per feed | Kept |

- **There are no user preferences.** `user_prefs` was dropped with the chat interfaces ([ADR-0008](adr/0008-remove-chat-interfaces.md)).
- **The results schema is replaced, not migrated.** A database from an older version has `results` and `user_prefs` dropped and recreated at startup.
- Cache keys never include the caller, so everyone shares the cache. Cached findings keep their TLP label.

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
2. **Result label.** Every finding is returned, with its own TLP. The result as a whole is labelled in `TaskResult.tlp` with the most restrictive TLP among its findings with data (for example TLP:RED if one MISP event is RED). Rows without data (no data, not configured, error, timeout) carry no source information and do not count.
3. **Query OPSEC.** The caller can label the *question* itself with the `tlp` field of `POST /v1/tasks/{task}`, e.g. `{"value": "example.com", "tlp": "amber"}`. The default comes from `RAVN_DEFAULT_QUERY_TLP` (`green`). For a query labelled AMBER or higher:
   - `submit` tasks are refused.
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
  - The MITRE ATT&CK TAXII server is the example feed. It loads the ATT&CK knowledge base used by the `attack` task.
- **MISP** (`intel/misp.py`, the MISP REST API over httpx; see [ADR-0005](adr/0005-misp-over-rest.md)):
  - **API:** attribute search (used by lookups and the `misp` task); adding events and sightings (submit).
  - **Feeds:** MISP feed format, i.e. `manifest.json` plus event files.
  - **Export:** `GET /v1/results/{id}/misp` writes a native MISP event, `…/stix` a STIX bundle. Conversion between the two formats with misp-stix is not implemented yet.
- **Import limits.** A bundle or MISP event taken into the store is bounded by `RAVN_IMPORT_MAX_BYTES` (default 5 MiB), `RAVN_IMPORT_MAX_OBJECTS` (default 10 000) and a JSON nesting depth of 64.
- **Lookups check the store first,** through the `local_intel` provider. A match is shown as "seen in feed *X*", with that feed's TLP.

## 11. Rendering and i18n (removed)

Removed by [ADR-0008](adr/0008-remove-chat-interfaces.md): there is no text renderer and no translation layer. Ravn returns `TaskResult` JSON, and the data from each source is returned as received.

## 12. Security model

| Threat | Control |
|---|---|
| **Leaked API keys** | Keys come from env or `/run/secrets` only. A log filter redacts every configured secret value. Error responses carry no request details |
| **SSRF:** Ravn made to fetch internal or attacker URLs | Ravn never fetches a user-supplied URL or host. `BaseProvider.http` only talks to the provider's `base_urls` |
| **Untrusted data** in responses | Everything a source or an import returns is untrusted: values are length-limited, never interpreted as markup or instructions, and returned as JSON. The API sends `X-Content-Type-Options: nosniff` and `Cache-Control: no-store` |
| **TLP leaks** | Ravn shows every finding to everyone who holds the token (ADR-0006), so the boundary is `RAVN_API_TOKEN`. Every result carries its TLP label |
| **Configuration disclosure** | The unauthenticated endpoints return timings and status only. Which sources exist, whether they are configured, their quota and their errors stay on `GET /providers`, which needs the token (§14) |
| **OPSEC leaks** to public scan services | Lookup and submit are separate. Query TLP blocks submits. urlscan submissions default to `private` |
| **Unwanted callers** (a leaked API token) | The API refuses every call without `RAVN_API_TOKEN` and compares the token in constant time. Rotate the token by changing the secret and restarting |
| **Malicious import files** (huge, deeply nested) | Size, object-count and depth limits; strict schema validation |
| **Quota exhaustion and DoS** | Per-provider rate limiter and circuit breaker; caching; `extract` capped at `RAVN_EXTRACT_MAX_IOCS` |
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
