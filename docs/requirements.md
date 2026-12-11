# Requirements

Each requirement has a stable ID. Code, tests and other docs refer to these IDs, so never reuse one: mark a dropped requirement **Withdrawn** instead.

**Priority:** **Must** = needed for v1 · **Should** = planned for v1, can slip to v1.x · **Could** = nice to have.

Design details are in [architecture.md](architecture.md). The task catalogue is in [commands.md](commands.md).

## Implementation status (v0.1)

Everything marked **Must** is implemented, except where this table says otherwise. The table also covers every **Should** and **Could** that is not done. Withdrawn requirements are not repeated here; they are marked in place below.

| ID | Status |
|---|---|
| FR-ENG-07 (long-running jobs) | Nothing to wait for: there is no acknowledgement step and no submit task in the catalogue. `POST /v1/tasks/{task}` returns when the task finishes |
| FR-INT-05 (MISP add) | Attribute search is done. Adding events and sightings is not implemented |
| FR-INT-07 (MISP↔STIX via misp-stix) | Not implemented. Export writes native MISP and STIX ([ADR-0005](adr/0005-misp-over-rest.md)) |

## Functional requirements

### FR-IF: Interfaces

| ID | Requirement | Acceptance criteria | Priority |
|---|---|---|---|
| FR-IF-01 | Discord slash commands | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |
| FR-IF-02 | Discord message context-menu command | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |
| FR-IF-03 | REST API | `POST /v1/tasks/{task}` runs any task for a caller with the `RAVN_API_TOKEN` bearer token. `GET /v1/tasks` lists them, and `GET /v1/tasks/{task}` returns one task's definition. `POST /v1/extract` extracts and enriches every IoC in a text. `GET /v1/results/{id}/{fmt}` exports a stored result. OpenAPI is served at `/openapi.json` | Must |
| FR-IF-04 | MCP server | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |
| FR-IF-05 | CLI | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |
| FR-IF-06 | One engine for every task | The API holds no task logic. Every task runs through the same engine, so the same input gives the same `TaskResult` | Must |
| FR-IF-07 | Provider inventory | `GET /providers` returns every provider in the registry with its state (`ready`, or `disabled` when it was switched off or is missing its credential), why it is disabled, accepted IoC types, TLP, disclosure flag, rate limits, remaining daily quota, circuit state and the outcome of its last call. It needs the bearer token | Must |

### FR-IOC: Indicator handling

| ID | Requirement | Acceptance criteria | Priority |
|---|---|---|---|
| FR-IOC-01 | Detect IoC type | Detects IPv4, IPv6, domain, URL, MD5, SHA1, SHA256, SHA512, email, CVE, ASN, BTC, ATT&CK ID and international phone numbers (`+` or `00` prefix, normalised to E.164). If a value is ambiguous, Ravn asks for an explicit task instead of guessing | Must |
| FR-IOC-02 | Refang input | Accepts `hxxp(s)`, `[.]`, `(.)`, `[dot]`, `[:]`, `[@]` and similar, and normalises them before lookup | Must |
| FR-IOC-03 | Validate input | Rejects private, loopback, link-local, multicast and reserved IPs, malformed domains and hashes of the wrong length, with the reason in the 422 response | Must |
| FR-IOC-04 | No clickable output | IoCs are returned as plain values in JSON. Nothing turns an IoC into a link or into markup | Must |
| FR-IOC-05 | Bulk extraction | `extract` removes duplicates and caps the number of IoCs at `RAVN_EXTRACT_MAX_IOCS` (default 20). The response reports how many were skipped and lists the unsupported values | Must |

### FR-ENG: Enrichment engine

| ID | Requirement | Acceptance criteria | Priority |
|---|---|---|---|
| FR-ENG-01 | Declarative tasks | A task combining existing providers is added with a YAML file only. `ravn --check` validates every task file | Must |
| FR-ENG-02 | Parallel fan-out | Providers are called concurrently, with a timeout per provider and an overall task timeout | Must |
| FR-ENG-03 | Partial results | A failed, timed-out, rate-limited or unconfigured provider never fails the whole task. The result lists each one with its reason | Must |
| FR-ENG-04 | Verdict aggregation | Each task shows one verdict (malicious / suspicious / harmless / unknown), using its `worst` or `weighted` strategy | Must |
| FR-ENG-05 | Local intel first | Every lookup task checks the local intel store. A match is shown as "seen in feed X" with that feed's TLP | Must |
| FR-ENG-06 | Lookup and submit are separate | `submit()` can only be reached from tasks with `kind: submit`. `ravn --check` rejects a lookup task that names a submit-only provider | Must |
| FR-ENG-07 | Long-running jobs | There is no acknowledgement step: `POST /v1/tasks/{task}` holds the call until the result is ready, bounded by the task's timeout (`RAVN_TASK_TIMEOUT_SECONDS`) | Must |
| FR-ENG-08 | Caching | Responses are cached per provider with a TTL. Cache keys do not include the caller. `RAVN_<PROVIDER>_CACHE_TTL` overrides the default | Must |
| FR-ENG-09 | Rate limits and backoff | Each provider has a limiter set to its documented quota. On 429, Ravn honours `Retry-After`. A circuit breaker opens after 5 consecutive failures for 60 s (configurable) | Must |
| FR-ENG-10 | Auto-disable | A provider without credentials is disabled, never called, and reported as "not configured" in its finding | Must |

### FR-OUT: Output

| ID | Requirement | Acceptance criteria | Priority |
|---|---|---|---|
| FR-OUT-01 | Discord result layout | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |
| FR-OUT-02 | Overflow | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |
| FR-OUT-03 | No link previews | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |
| FR-OUT-04 | No mentions, escaped markdown | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |
| FR-OUT-05 | Threads | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |
| FR-OUT-06 | Export | `GET /v1/results/{result_id}/{fmt}` returns the stored result with that ID as a STIX 2.1 bundle (`stix`) or a MISP event (`misp`). There is no "latest" result: the ID is the only handle. An unknown result or format is a 404 | Must |

### FR-ACC: Access

Ravn has no access control of its own ([ADR-0006](adr/0006-open-access.md)). Who can use it is decided by `RAVN_API_TOKEN` alone.

| ID | Requirement | Acceptance criteria | Priority |
|---|---|---|---|
| FR-ACC-01 | Team definitions | Withdrawn by [ADR-0006](adr/0006-open-access.md) | — |
| FR-ACC-02 | Most specific match | Withdrawn by ADR-0006 | — |
| FR-ACC-03 | Threads use their parent | Withdrawn by ADR-0006 | — |
| FR-ACC-04 | Unmatched contexts | Withdrawn by ADR-0006 | — |
| FR-ACC-05 | Refusal | Withdrawn by ADR-0006 | — |
| FR-ACC-06 | Invocation log | Each task run is logged at NOTICE with the task, the IoC type, the verdict and the result ID. There is no platform, guild, channel or user to record. The IoC value is logged only at INFO | Must |
| FR-ACC-07 | Reload | Withdrawn by ADR-0006 (there is no `teams.yaml` to reload) | — |
| FR-ACC-08 | Open access | Everyone who holds `RAVN_API_TOKEN` may run every task and sees every finding, whatever its TLP. A stored result can be exported by anyone who has its ID. The token is compared in constant time, and every `/v1` call is refused when it is not set | Must |

### FR-TLP: Traffic Light Protocol

What TLP is and how Ravn uses it: [architecture.md §9](architecture.md#9-traffic-light-protocol-tlp).

| ID | Requirement | Acceptance criteria | Priority |
|---|---|---|---|
| FR-TLP-01 | TLP model | TLP 2.0 labels ordered CLEAR < GREEN < AMBER < AMBER+STRICT < RED. TLP 1.0 WHITE is read as CLEAR | Must |
| FR-TLP-02 | Every result is labelled | Every `Finding` and every stored indicator has a TLP. Sources use the default in [providers.md](providers.md) unless `RAVN_<PROVIDER>_TLP` overrides it. Imported data keeps its own marking, and the most restrictive one applies when there are several | Must |
| FR-TLP-03 | Output ceiling | Withdrawn by [ADR-0006](adr/0006-open-access.md): every finding is shown, whatever its TLP | — |
| FR-TLP-04 | Query TLP | Every task request takes an optional `tlp` field. The default is `RAVN_DEFAULT_QUERY_TLP`. At AMBER or higher, submit tasks are refused and `discloses_query` providers are skipped | Must |
| FR-TLP-05 | Result label | Each result shows the most restrictive TLP among its findings with data. Rows without data do not count | Must |
| FR-TLP-06 | TLP on export | STIX exports carry TLP marking-definitions. MISP exports carry `tlp:*` tags | Must |
| FR-TLP-07 | Single enforcement point | Withdrawn by ADR-0006: there is no TLP filtering left to enforce | — |

### FR-INT: Threat-intel formats

| ID | Requirement | Acceptance criteria | Priority |
|---|---|---|---|
| FR-INT-01 | STIX 2.1 import | Bundles are parsed into the intel store. Simple equality patterns are matchable. Other patterns are stored and displayed but not matched | Must |
| FR-INT-02 | STIX 2.1 export | A `TaskResult` becomes a valid STIX 2.1 bundle with SCOs, an indicator (if malicious or suspicious), notes, a Ravn identity and TLP markings. The output validates with `stix2` | Must |
| FR-INT-03 | TAXII 2.1 client | Discovery, API roots, collections, and polling with `added_after` and pagination, on the schedule in `feeds.yaml`. The cursor survives restarts | Must |
| FR-INT-04 | MITRE ATT&CK | The ATT&CK knowledge base is loaded from the ATT&CK TAXII server, or a local STIX bundle for offline use. `attack` resolves techniques, tactics, groups and software by ID or name | Must |
| FR-INT-05 | MISP API | Attribute search for any IoC (the `misp` task and lookups). Adding events and sightings through submit tasks | Must (search) / Should (add) |
| FR-INT-06 | MISP feeds | Feeds in MISP feed format (`manifest.json` plus events) are imported into the store | Should |
| FR-INT-07 | MISP↔STIX | `GET /v1/results/{id}/{fmt}` produces either format. Conversion between them with `misp-stix` is not implemented | Should |
| FR-INT-08 | File import | A STIX bundle or MISP event taken into the store is bounded by `RAVN_IMPORT_MAX_BYTES` (default 5 MiB), `RAVN_IMPORT_MAX_OBJECTS` (default 10 000) and a JSON nesting depth of 64. An object with no marking takes the feed's `default_tlp` | Should |
| FR-INT-09 | Feed status | Every feed's last sync, object count and last error are kept in `feed_state` | Must |
| FR-INT-10 | Expiry | Indicators expire at `valid_until`, or after the feed's `max_age` (default 90 days) | Must |

### FR-I18N: Languages

Withdrawn as a group: there is no text renderer and no translation layer ([ADR-0008](adr/0008-remove-chat-interfaces.md)). The IDs stay so they are never reused.

| ID | Requirement | Acceptance criteria | Priority |
|---|---|---|---|
| FR-I18N-01 | Everything Ravn writes is translatable | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |
| FR-I18N-02 | Locales | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |
| FR-I18N-03 | Locale precedence | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |
| FR-I18N-04 | Personal language | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |
| FR-I18N-05 | Localised commands | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |
| FR-I18N-06 | "Show in my language" | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |
| FR-I18N-07 | Source data untouched | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |

## Non-functional requirements

### NFR-MAINT: Maintainability (the "outlive AI tools" goal)

| ID | Requirement | Acceptance criteria |
|---|---|---|
| NFR-MAINT-01 | Pinned toolchain | Python version in `.python-version` (3.14). `uv.lock` committed. All installs use `uv sync --frozen` |
| NFR-MAINT-02 | Wheels only | Third-party dependencies install without building from source (`--no-build`). The Docker build fails otherwise |
| NFR-MAINT-03 | Quality gates | `ruff check`, `ruff format --check`, `mypy --strict` and `pytest` pass in CI |
| NFR-MAINT-04 | No network in tests | Tests use recorded, sanitised fixtures (respx). Any real outbound connection fails the test run |
| NFR-MAINT-05 | SDK policy | SDKs only if open source or free to use and maintained, always behind the provider interface ([ADR-0003](adr/0003-sdk-policy.md)) |
| NFR-MAINT-06 | Decisions documented | Every architectural decision has an ADR in `docs/adr/`. Docs change in the same commit as the behaviour they describe |
| NFR-MAINT-07 | No AI at runtime | Ravn needs no LLM or AI service to run or to produce results |

### NFR-SEC: Security

| ID | Requirement | Acceptance criteria |
|---|---|---|
| NFR-SEC-01 | Secrets | Read from env or `/run/secrets`. Redacted from logs. Never shown in a response |
| NFR-SEC-02 | No SSRF | Outbound HTTP only to the configured provider `base_urls`. User-supplied URLs and hosts are never fetched |
| NFR-SEC-03 | Untrusted data | All source and imported content is length-limited and never interpreted as markup or as instructions |
| NFR-SEC-04 | Container | Runs as non-root with a read-only root filesystem. Writes only to `/data` and `/tmp` |
| NFR-SEC-05 | TLS | Certificate verification is on for every outbound call. It can be turned off per provider only for self-hosted services (MISP, Dependency-Track, FreshRSS), and doing so logs a WARNING at startup |

### NFR-OPS: Operations

| ID | Requirement | Acceptance criteria |
|---|---|---|
| NFR-OPS-01 | Log levels | RFC 5424 levels 0–7. `RAVN_LOG_LEVEL` accepts a number or a name. Default NOTICE |
| NFR-OPS-02 | Log formats | The log file is JSONL (one object per line) and rotates by size. stdout is text, or JSONL when configured |
| NFR-OPS-03 | Health | `/healthz` reports that the process is alive. `/readyz` checks the database and answers 503 when it cannot reach it. `/health` needs no token and returns the program status, version, start time, uptime, database state and a lean reachability summary of every provider endpoint (last check time, status and round trip per endpoint). It carries no provider configuration, which lives on `GET /providers` instead (FR-IF-07). The background check runs every `RAVN_HEALTH_CHECK_INTERVAL` (default `5m`; `0` switches it off). It answers 503 only when the database is unreachable |
| NFR-OPS-04 | Metrics | Prometheus `/metrics` exists but is disabled unless `RAVN_METRICS_ENABLED=true` |
| NFR-OPS-05 | Delivery | GitHub Actions builds a multi-arch (amd64, arm64) image and pushes it to `ghcr.io/hackitguys/ravn` |
| NFR-OPS-06 | Config check | `ravn --check` validates the environment, the task files and `feeds.yaml` and exits non-zero on error |

### NFR-PERF: Performance

| ID | Requirement | Acceptance criteria |
|---|---|---|
| NFR-PERF-01 | Responsiveness | With healthy providers, an `ip` lookup completes within 10 s at p95. The default overall task timeout is 15 s |
