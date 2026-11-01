# Architecture

This document describes how Ravn is built. Read it before changing any code. Requirements IDs (FR-…, NFR-…) refer to [requirements.md](requirements.md).

## 1. Overview

Ravn uses a **ports-and-adapters** design ([ADR-0001](adr/0001-ports-and-adapters.md)):

- **Chat platforms and other front ends are adapters.** They turn incoming events into a platform-neutral `Request` and render a `TaskResult` back.
- **All logic lives in the core.** That covers access, TLP, tasks, providers, the intel store and caching. The core has no knowledge of Discord or any other platform.

```
 Discord adapter      REST API (FastAPI)      MCP server      CLI (Click)
 (later: Slack, Mattermost, Teams, Matrix)
        │                    │                     │               │
        └──── normalise → Request{platform, context, user, locale, task, args, query_tlp}
                              │
                Team access check (teams.yaml) ── NOTICE log line
                              │
                Task engine (tasks/*.yaml: IoC types → providers, verdict strategy)
                              │  asyncio.gather, one timeout per provider
        Local intel store ─┬─ Provider registry ── TTL cache ── rate limiter ── circuit breaker
        (STIX/TAXII/MISP)  │                       │
                           └─ Providers (one module each: lookup() / submit() → Finding{tlp, …})
                              │
                TLP enforcement → Renderer (Discord embeds/files · JSON · STIX/MISP export) → i18n
```

## 2. Runtime model

- **One process, one asyncio event loop.** `ravn run` starts:
  - the enabled chat adapters
  - the FastAPI app (REST, MCP, health, metrics)
  - the feed poller
- **Sync SDKs** (e.g. `shodan`, `pymisp`) are called through `asyncio.to_thread` so they never block the loop.
- **One image.** It provides these subcommands:
  - `ravn run`: everything enabled in config
  - `ravn mcp --stdio`: MCP over stdio, for local AI assistants
  - `ravn lookup <task> <value> [--json] [--team NAME]`: one-off CLI lookup
  - `ravn feeds sync [NAME]`: run a feed sync now
  - `ravn i18n extract|update|compile`: manage translation catalogs
  - `ravn check-config`: validate env, `teams.yaml`, `feeds.yaml` and task files, then exit
- **State lives in one SQLite database** under `RAVN_DATA_DIR` (default `/data`). See §8.

## 3. Source layout

```
src/ravn/
  cli.py                 Click entry point (`ravn`)
  config.py              pydantic-settings: RAVN_* env + /run/secrets
  logging.py             RFC 5424 levels, JSONL file handler, secret redaction
  metrics.py             Prometheus counters (exposed only when enabled)
  services.py            builds and wires every component from Settings
  util.py                durations, secrets, size/depth-limited JSON
  core/
    ioc.py               detect / refang / normalise / validate / defang / extract
    models.py            IoC, Fact, Finding, TaskResult, Request, Verdict
    engine.py            runs a task: access → OPSEC → providers → verdict → TLP
    tasks.py             loads and validates tasks/*.yaml
    access.py            teams.yaml matching
    cache.py             TTL cache (SQLite)
    ratelimit.py         per-provider limiter, daily quota, circuit breaker
    stores.py            stored results and user preferences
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
    render.py            shared, safe rendering (labels, defanging, control-character stripping)
    discord/             bot, renderer, command translator
    api.py               FastAPI (REST, health, metrics)
    text.py              CLI output
  i18n/
    __init__.py          Translator, locale resolution, N_/NP_ markers
    catalog.py           `ravn i18n …` (extract, check, update, init, compile)
    locales/messages.pot, locales/{nb,es}/LC_MESSAGES/messages.po
tasks/*.yaml             built-in task definitions
config/*.example.yaml    example teams.yaml / feeds.yaml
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
    TEXT = "text"  # free text, e.g. ATT&CK names


class IoC(BaseModel):  # frozen
    type: IoCType
    value: str  # normalised and refanged, e.g. "example.com"
    original: str  # exactly what the user sent


class Verdict(StrEnum):  # severity: malicious > suspicious > harmless > unknown
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    HARMLESS = "harmless"
    UNKNOWN = "unknown"


class Fact(BaseModel):
    label: str  # English msgid, translated at render time
    value: str  # data from the source: UNTRUSTED, never translated ...
    translate_value: bool = False  # ... unless it is one of Ravn's own msgids ("yes")


class Finding(BaseModel):
    provider: str  # registry name, e.g. "abusech_threatfox"
    provider_name: str  # display name, e.g. "ThreatFox"
    ioc: IoC
    status: Literal["ok", "not_found", "error", "timeout", "skipped", "withheld"]
    verdict: Verdict = Verdict.UNKNOWN
    score: int | None = None  # 0–100, higher = more malicious
    facts: list[Fact] = []
    tags: list[str] = []  # untrusted
    links: list[str] = []  # https links to the provider's own web UI
    tlp: TLP
    raw: dict[str, Any] = {}  # response data, for JSON/STIX export
    error: str | None = None  # English msgid for error/timeout/skipped
    cached: bool = False
    fetched_at: datetime


class TaskResult(BaseModel):
    id: str  # UUIDv7; used by export and "show in my language"
    task: str
    ioc: IoC
    request: Request
    findings: list[Finding]  # at or below the team's TLP ceiling
    private_findings: list[Finding] = []  # above it, for the requester only
    withheld: dict[TLP, int] = {}  # counts of findings withheld by the ceiling
    verdict: Verdict  # aggregated over `findings` only
    tlp: TLP  # highest TLP among `findings` that have data
    started_at: datetime
    finished_at: datetime


class Request(BaseModel):
    platform: Literal["discord", "api", "mcp", "cli"]
    context: PlatformContext  # guild_id, channel_id, parent_channel_id, is_dm
    user_id: str
    team: str | None  # resolved by the adapter through access.py
    locale: str = "en"  # resolved by the i18n precedence rules (§11)
    task: str
    args: dict[str, str] = {}
    query_tlp: TLP = TLP.GREEN
```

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

`BaseProvider` supplies:

- **`self.http`.** A shared `httpx.AsyncClient` wrapper that:
  - only allows requests to `base_urls`, which is the SSRF guard (NFR-SEC-02)
  - applies the provider's rate limiter
  - retries on 429/5xx, honouring `Retry-After`
  - enforces the timeout
  - verifies TLS
  - sets the `User-Agent: Ravn/<version>` header
- **Helpers.**
  - `self.finding(...)`, `self.not_found()`, `self.error(msgid)` and `self.skipped(msgid)`. These fill in `provider`, `tlp` and `fetched_at`.
  - `self.secret(setting)` for API keys.
  - The module functions `fact(label, value)` and `flag(label, bool)` for facts.
- **`DatasetProvider`.** For downloaded lists (Tor exits, cloud ranges, CISA KEV). It loads and refreshes the data, keeps the previous copy if a refresh fails, and is never cached.
- **Settings access** through `self.settings`. The provider's `RAVN_<NAME>_*` fields are defined in `config.py`.

**Rules:**

- Use an SDK only if it is open source or free to use and actively maintained ([ADR-0003](adr/0003-sdk-policy.md)). Otherwise write a thin `httpx` client.
- `lookup()` never changes anything at the source. Anything that sends data to a source (scan, upload, report, add) belongs in `submit()`, and only `kind: submit` tasks may call it.
- No exception ever reaches the engine. The engine calls `BaseProvider.run_lookup()` / `run_submit()`, which wrap `lookup()` / `submit()` and turn exceptions into a `Finding` with `status="error"` or `"timeout"`. Provider code can therefore let HTTP and parsing errors raise.
- IoC values inserted into URL paths are always percent-encoded (`urllib.parse.quote(value, safe="")`).
- Everything a provider returns in `facts`, `tags` and `raw` is untrusted data.
- The engine calls `provider.run()`, which returns a **list** of findings. Normally that is the one finding from `run_lookup()`. `misp` returns one finding per TLP and `local_intel` one per feed, so the team ceiling applies to each part separately.
- The **local intel store** is exposed as the pseudo-provider `local_intel`, and the ATT&CK knowledge base as `attack`, so tasks list them like any other source.

The full list of sources, with their defaults, is in [providers.md](providers.md).

## 6. Tasks

A **task** is a YAML file in `tasks/`. Operators can add or override tasks through `RAVN_TASKS_DIR`. A task says:

- which IoC types it accepts
- which providers to ask, with optional per-provider parameters
- how to combine their verdicts
- its timeout
- whether it is a `lookup` or a `submit` task

The schema is in [configuration.md](configuration.md#task-files). Example: [tasks/enrich-ip.yaml](../tasks/enrich-ip.yaml).

**Engine flow (`core/engine.py`):**

1. **Parse the input.** Detect, refang and validate the IoC (`core/ioc.py`). Reject private and reserved IPs, malformed values and IoC types the task does not accept.
2. **Check access.** Resolve the team (§7). If the team may not run the task, refuse and say so.
3. **Apply query OPSEC.** If `query_tlp` is AMBER or higher, a `submit` task is refused, and providers with `discloses_query: true` are skipped (§9.2, item 3).
4. **Fan out.** Run every configured provider through `asyncio.gather`. Each call goes through the cache, then the circuit breaker, then the rate limiter, then the provider, and has its own timeout. The task also has an overall timeout.
5. **Aggregate** the verdict with the task's strategy:
   - `worst` (default): the most severe verdict any provider gave.
   - `weighted`: providers weighted by the factors in the task file.
6. **Enforce TLP** (§9.2) and build the `TaskResult`.
7. **Store the result** for export and re-rendering (§8).
8. **Render** in the requester's locale.

## 7. Access control (team level)

[ADR-0002](adr/0002-team-level-access-and-tlp.md) records this decision. It is deliberately simple: **access is granted to a team, not to individual users.** Everyone in a matching channel or server gets that team's tools.

- `teams.yaml` lists teams. Each team has a `match` block, a list of `tasks` (or `"*"`) and a `max_tlp`.
- **Discord matching:**
  - A request matches a team by `channel_ids`, otherwise by `guild_ids`. The most specific match wins (channel before guild), and ties go to the first team in the file.
  - **Threads and forum posts are matched by their parent channel**, never by their own ID.
- **REST and MCP:** a request matches the team whose `match.api_token_env` names the environment variable holding the bearer token the caller presented.
- **CLI:** `--team NAME` selects a team. Without it, the CLI gets every task, because it is an operator tool run inside the container.
- **Unmatched requests**, including DMs, can only run `help` and `language`.
- **Every invocation is logged at NOTICE:** platform, guild, channel, user ID, team, task and IoC type. The IoC value itself is logged only at INFO.

Per-user roles and an audit log are on the TODO list.

## 8. Storage

Ravn keeps everything in one SQLite database (`/data/ravn.sqlite3`, WAL mode):

| Table | Purpose | Retention |
|---|---|---|
| `cache` | Provider responses, keyed by provider + IoC + params | Per provider `cache_ttl` |
| `results` | Recent `TaskResult`s for `export` and "show in my language" | `RAVN_RESULT_RETENTION` (default 24 h) |
| `user_prefs` | Per-user locale choice (`platform`, `user_id`, `locale`) | Until reset |
| `intel_indicators` | Indicators from TAXII, MISP feeds and imports, each with its TLP, source and validity | `valid_until`, or the feed's `max_age` (default 90 days) |
| `intel_objects` | Other STIX objects, e.g. the ATT&CK knowledge base | Replaced on every sync |
| `feed_state` | Last sync time, `added_after` cursor, counts, last error per feed | Kept |

Cache keys never include the user, so all teams share the cache. Cached findings still carry their TLP and are filtered for each requester.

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

`intel/tlp.py` defines one `TLP` enum with that ordering. Every `Finding` and every stored indicator carries a TLP. TLP enforcement happens **in one place only**: the engine's last step before rendering.

1. **Source labels.** Every result is labelled where it comes from:
   - Public OSINT sources default to **CLEAR**.
   - Sources whose licence terms restrict redistribution default to **GREEN** or **AMBER**.
   - Internal systems and personal data default to **AMBER** or **AMBER+STRICT**.
   - Data imported from MISP, STIX or TAXII **keeps its own markings**. If an object has several markings, the most restrictive one applies.
   - Defaults are listed per source in [providers.md](providers.md) and can be overridden with `RAVN_<PROVIDER>_TLP`.
2. **Output ceiling.** Each team has a `max_tlp`. When a finding's TLP is above it:
   - The finding is **withheld**. The reply says, for example, "1 result withheld (TLP:AMBER)". This tells the reader something exists without leaking what it is.
   - If the team sets `ephemeral_above_ceiling: true`, the withheld findings are sent **ephemerally** to the requester only.
   - Rows without data (no data, not configured, error, timeout) carry no source information and are always shown; they never count as withheld.
   - The overall result shows the highest TLP among the displayed findings that have data.
3. **Query OPSEC.** The person asking can label the *question* itself with the `tlp` option on any task, e.g. `/ravn domain example.com tlp:amber`. The default comes from the team's `default_query_tlp`, else `RAVN_DEFAULT_QUERY_TLP` (`green`). For a query labelled AMBER or higher:
   - `submit` tasks are refused (URL scans, uploads, MISP/ThreatFox submissions).
   - Lookup providers with `discloses_query: true` are skipped.

   This stops an indicator from an ongoing investigation being leaked to a service where the adversary might see it.
4. **Exports.**
   - STIX 2.1 bundles get the standard TLP marking-definition objects (TLP 2.0, or TLP 1.0 for older consumers).
   - MISP exports get `tlp:*` tags (`tlp:clear`, `tlp:green`, `tlp:amber`, `tlp:amber+strict`, `tlp:red`).
   - An export never contains findings above the requester's team ceiling.

### 9.3 Mappings

| Source format | Mapping |
|---|---|
| STIX 2.1 TLP 2.0 marking-definitions | 1:1 |
| STIX 2.1 TLP 1.0 marking-definitions | WHITE→CLEAR, GREEN, AMBER, RED |
| MISP tags | `tlp:clear`/`tlp:white`→CLEAR, `tlp:green`, `tlp:amber`, `tlp:amber+strict`, `tlp:red` |
| Unmarked imported data | The feed's `default_tlp`. `/ravn import` makes the `tlp` option mandatory for unmarked files |

The marking-definition object IDs are constants in `intel/tlp.py`. They come from the published OASIS and FIRST definitions and are never typed in by hand elsewhere.

## 10. Threat-intel formats and the local intel store

[ADR-0004](adr/0004-stix-taxii-misp-intel-store.md) records this decision.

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
  - **Export:** `export` writes a native MISP event or a STIX bundle. Conversion between the two formats with misp-stix is not implemented yet.
- **Imports through Discord** (`/ravn import` with an attached file) have hard limits:
  - file size: `RAVN_IMPORT_MAX_BYTES`, default 5 MiB
  - object count: `RAVN_IMPORT_MAX_OBJECTS`, default 10 000
  - JSON nesting depth: 64
- **Lookups check the store first,** through the `local_intel` provider. A match is shown as "seen in feed *X*", with that feed's TLP.

## 11. Rendering and i18n

- **Text and translation:**
  - Every text Ravn writes itself goes through gettext: labels, verdicts, errors, help, and command names and descriptions.
  - `Fact.label` and error messages are English msgids, translated at render time.
  - Data returned by sources (`Fact.value`, tags) is shown as-is, **never translated**.
- **Locale precedence:**
  1. the user's own choice (`/ravn language`, stored in `user_prefs`)
  2. the user's Discord client locale, if Ravn has that language
  3. `RAVN_DEFAULT_LOCALE`
  4. `en`
- **Shared channels:** a result is rendered in the requester's locale. The "🌐 Show in my language" button re-renders the stored result ephemerally for whoever clicks it, so a language choice only affects that user.
- **Shipped catalogs:** only `en` has content. `nb` (Norwegian Bokmål) and `es` (Spanish) exist as empty catalogs, so any missing translation falls back to English.
- **Discord locale mapping:** `no` → `nb`; `es-ES` and `es-419` → `es`.
- **Command strings:** Discord command names, command descriptions and option descriptions sit in the same catalog, with the contexts `discord:command-name`, `discord:command-description` and `discord:option-description`. Labels in Python code are marked with `N_()` (a no-op marker) and translated at render time with `_()`.
- **Terminology:** IoC values, TLP labels, ATT&CK IDs, product names and other fixed terms are never translated. See [i18n-glossary.md](i18n-glossary.md).

## 12. Security model

| Threat | Control |
|---|---|
| **Leaked API keys** | Keys come from env or `/run/secrets` only. A log filter redacts every configured secret value. Error messages shown in chat never contain request details |
| **SSRF:** Ravn made to fetch internal or attacker URLs | Ravn never fetches a user-supplied URL or host. `BaseProvider.http` only talks to the provider's `base_urls` |
| **Malicious links in chat** | IoCs and URLs inside source data are defanged (`hxxp[://]`, `example[.]com`, `1.2.3[.]4`). Ravn never puts URLs in message content, and plain-text replies suppress embeds, so Discord's crawler never visits attacker infrastructure |
| **Mention and markdown injection** through source data (e.g. a WHOIS org name "@everyone") | `AllowedMentions.none()` on every message. All untrusted values are markdown-escaped and length-limited |
| **Prompt injection** through MCP: source data instructing the AI assistant | MCP tool results put untrusted data in a clearly labelled `untrusted_data` field, with a notice. Ravn itself never runs an LLM |
| **TLP leaks** | One enforcement point (§9.2). Exports apply the same filter. Decision-matrix tests |
| **OPSEC leaks** to public scan services | Lookup and submit are separate. Query TLP blocks submits. urlscan submissions default to `private` |
| **Access bypass** through threads, DMs or forum channels | Threads resolve to their parent channel. Unmatched contexts get only `help` and `language` |
| **Malicious import files** (huge, deeply nested) | Size, object-count and depth limits; strict schema validation |
| **Quota exhaustion and DoS** | Per-provider rate limiter and circuit breaker; caching; `extract` capped at `RAVN_EXTRACT_MAX_IOCS` |
| **Supply chain** | `uv.lock` with hashes; wheels-only installs; images pinned by digest; Renovate for updates |
| **Container breakout surface** | Non-root user; read-only root filesystem (writes go only to `/data` and `/tmp`); no shell needed at runtime |

## 13. Logging

Ravn uses the eight RFC 5424 severity levels. Python's built-in levels are extended with EMERGENCY, ALERT and NOTICE.

| Level | Name | Python value | Used for |
|---|---|---|---|
| 0 | EMERGENCY | 70 | Ravn cannot run at all |
| 1 | ALERT | 60 | Immediate action needed (e.g. every adapter disconnected) |
| 2 | CRITICAL | 50 | A component has failed (e.g. the store is unreadable) |
| 3 | ERROR | 40 | A request or feed sync failed |
| 4 | WARNING | 30 | Degraded: provider circuit open, quota nearly used up |
| 5 | **NOTICE** (default) | 25 | Normal but significant: start/stop, command invocations, feed syncs |
| 6 | INFO | 20 | Details: provider calls, cache hits, IoC values |
| 7 | DEBUG | 10 | Everything else |

- `RAVN_LOG_LEVEL` takes a number (`0`–`7`) or a name. Messages at the chosen level and every more severe level are logged. The default is **NOTICE**.
- **Log file** (`RAVN_LOG_FILE`): JSONL, one JSON object per line, rotated by size. Fields: `ts` (RFC 3339 UTC), `level`, `severity` (0–7), `logger`, `msg`, plus structured extras (`task`, `provider`, `team`, `platform`, `duration_ms`, …).
- **stdout:** human-readable text by default; `RAVN_LOG_STDOUT_FORMAT=json` switches it to the same JSONL format.
