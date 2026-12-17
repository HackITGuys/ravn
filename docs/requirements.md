# Requirements

> **Note (ADR-0022, 2026-12-16):** the in-process provider, feed and subscriber model this
> document largely describes was removed. Ravn is now the API core; bot applications own
> sources, feeds and alerting via signed per-call callbacks ([docs/bots.md](bots.md)). The
> requirement IDs are kept stable; the document is being rewritten to the bot model (TODO.md).



Each requirement has a stable ID. Code, tests and other docs refer to these IDs, so never reuse one: mark a dropped requirement **Withdrawn** instead.



**Priority:** **Must** = needed for v1 · **Should** = planned for v1, can slip to v1.x · **Could** = nice to have.



Design details are in [architecture.md](architecture.md). The function catalogue is in [commands.md](commands.md).



## Implementation status (v0.1)



Everything marked **Must** is implemented, except where this table says otherwise. The table also covers every **Should** and **Could** that is not done. Withdrawn requirements are not repeated here; they are marked in place below.



| ID | Status |

|---|---|

| FR-IOC-07 (KB identifiers) | The indicator type is recognised and accepted, but no source can answer a KB number yet: the MSRC provider is not built. A KB lookup answers from the local intel store (not found) and MISP, and the CVE-only sources are left out of the findings |

| FR-INT-04 (ATT&CK) | The ATT&CK knowledge base is still loaded from its TAXII feed into the local store, but no lookup function accepts an ATT&CK ID, so a task marks one unsupported. `attack` was removed as a function by [ADR-0009](adr/0009-endpoint-families.md) |

| FR-INT-05 (MISP add) | Attribute search is done. Adding events and sightings is not implemented |

| FR-INT-07 (MISP↔STIX via misp-stix) | Not implemented. Export writes native MISP and STIX ([ADR-0005](adr/0005-misp-over-rest.md)) |



## Functional requirements



### FR-IF: Interfaces



| ID | Requirement | Acceptance criteria | Priority |

|---|---|---|---|

| FR-IF-01 | Discord slash commands | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |

| FR-IF-02 | Discord message context-menu command | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |

| FR-IF-03 | REST API | `GET /v1/lookups` lists the lookup functions and scans, with their kind and accepted indicator types. `GET /v1/lookup/{function}` and `GET /v1/scan/{function}` return one definition. `POST /v1/lookup/{function}` answers one question about one indicator with the standard IOC response (FR-OUT-07); `POST /v1/scan/{function}` starts a scan task and answers `202` with its UUIDv4; the task appears in `GET /v1/tasks` and may submit the indicator for a new scan. `POST /v1/tasks` starts an asynchronous task over a block of text and answers `202` with its UUIDv4; `GET /v1/tasks`, `GET /v1/tasks/{id}` and `GET /v1/tasks/{id}/events` read it. `GET /v1/results/{id}/{fmt}` retrieves a stored result (`json` as the standard IOC response, `stix` or `misp` as an export). Every `/v1` call and `/providers` needs the `RAVN_API_TOKEN` bearer token; `/healthz`, `/readyz` and `/health` do not. OpenAPI is served at `/openapi.json` | Must |

| FR-IF-04 | MCP server | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md). The MCP surface came back as a different requirement, FR-IF-09 ([ADR-0012](adr/0012-mcp-streamable-http.md)) | — |

| FR-IF-05 | CLI | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |

| FR-IF-06 | One engine for every function | The API holds no lookup logic. Every lookup and scan runs through the same engine, so the same input gives the same `LookupResult` | Must |

| FR-IF-07 | Provider inventory | `GET /providers` returns every provider in the registry with its state (`ready`, or `disabled` when it was switched off or is missing its credential), why it is disabled, accepted IoC types, TLP, disclosure flag, rate limits, remaining daily quota, circuit state and the outcome of its last call. It needs the bearer token | Must |

| FR-IF-08 | Lookup, scan and task are distinct | A lookup function answers one question about one indicator and never sends the indicator to a source. A scan function shares its name with a lookup function, runs that lookup's sources first, and submits only when none of them had a report. A task is an asynchronous job over many indicators. The word "task" is not used for a definition. A definition file is read from `lookups/*.yaml` (or `RAVN_LOOKUPS_DIR`), and `POST /v1/lookup/{name}` with an unloaded name is a 404 | Must |

| FR-IF-09 | MCP server | MCP over Streamable HTTP is served at `/mcp` on the API app and needs the `RAVN_API_TOKEN` bearer token: without it, a request is a 401. There is one tool per loaded lookup function, named `lookup_<function>`, built from the lookup set at startup; each takes `value` and an optional `tlp`. A call runs the same engine as `POST /v1/lookup/{function}` — same input parsing, CIDR expansion, OPSEC check, providers and stored result — and answers with the standard IOC response (FR-OUT-07): a flat `entries` list with one object per (service, indicator), each with the raw payload it returned and, on failure, the standard `error` definition `{code, type, message}`. An invalid indicator, an address block over `RAVN_CIDR_MAX_ADDRESSES` or an unknown `tlp` is a tool error, not a crash. Scans and tasks are not tools | Must |

| FR-IF-10 | MCP streaming and the agent dataset | Each `lookup_<function>` tool streams every source's answer as a `notifications/progress` message the moment the source answers (the engine's `on_finding` hook, in completion order, inside the same overall timeout), and returns the **agent dataset** (ADR-0019): the standard envelope whose `entries` are deduplicated (facts by label+value, tags, links) and carry a `context` block per entry — the provider's `about` line, the shared `verdict_meaning` (malicious > suspicious > harmless > unknown and how the aggregate is computed) and the provider's `score_meaning`. A client without a progress token gets no notifications and the same final result. A tool answer is reply-cached and stored like any lookup but is never published to a subscriber (only tasks publish, ADR-0010); `no_cache: true` bypasses the caches for that call, reading and writing nothing | Must |



### FR-IOC: Indicator handling



| ID | Requirement | Acceptance criteria | Priority |

|---|---|---|---|

| FR-IOC-01 | Detect IoC type | Detects IPv4, IPv6, domain, URL, MD5, SHA1, SHA256, SHA512, email, CVE, Microsoft KB number, ASN, BTC, ATT&CK ID and international phone numbers (`+` or `00` prefix, normalised to E.164). A type that no lookup function accepts is reported as unsupported in a task instead of failing the request | Must |

| FR-IOC-02 | Refang input | Accepts `hxxp(s)`, `[.]`, `(.)`, `[dot]`, `[:]`, `[@]` and similar, and normalises them before lookup | Must |

| FR-IOC-03 | Validate input | Rejects private, loopback, link-local, multicast and reserved IPs, malformed domains and hashes of the wrong length, with the reason in the 422 response | Must |

| FR-IOC-04 | No clickable output | IoCs are returned as plain values in JSON. Nothing turns an IoC into a link or into markup | Must |

| FR-IOC-05 | Bulk extraction | `POST /v1/tasks` removes duplicates and caps the number of indicators at `RAVN_TASK_MAX_IOCS` (default 20). The task reports how many were skipped, and each indicator no function accepts is marked unsupported with the reason | Must |

| FR-IOC-06 | CIDR and range targets | `/v1/lookup/ip` accepts a single address, a CIDR block or an `a-b` range. A block or range expands to at most `RAVN_CIDR_MAX_ADDRESSES` addresses (default 16, maximum 256) and returns one result per address, and the response says how many there were. A larger input is a 422 and never a partial answer. The limit is checked before any address is materialised, and every expanded address must be public | Must |

| FR-IOC-07 | KB identifiers | `IoCType.KB` recognises `KB` followed by five to eight digits, case-insensitively, and normalises it to upper case. `vulnerability` accepts the type, so `/v1/lookup/vulnerability` with a KB number is answered instead of refused with a 422. Sources that do not support `kb` are left out of the findings, so the result is an honest empty answer until a source can answer one | Must |



### FR-ENG: Enrichment engine



| ID | Requirement | Acceptance criteria | Priority |

|---|---|---|---|

| FR-ENG-01 | Declarative lookup functions | A function combining existing providers is added with a YAML file only, in `lookups/` or `RAVN_LOOKUPS_DIR`. `ravn --check` validates every function file | Must |

| FR-ENG-02 | Parallel fan-out | Providers are called concurrently, with a timeout per provider (`RAVN_PROVIDER_TIMEOUT_SECONDS`) and one overall timeout per lookup pass: the function's `timeout_seconds`, else `RAVN_LOOKUP_TIMEOUT_SECONDS` (default 15 s). A pass that runs out of time marks each unfinished provider as a timeout finding | Must |

| FR-ENG-03 | Partial results | A failed, timed-out, rate-limited or unconfigured provider never fails the whole lookup. The result lists each one with its reason | Must |

| FR-ENG-04 | Verdict aggregation | Each result shows one verdict (malicious / suspicious / harmless / unknown), using the function's `worst` or `weighted` strategy | Must |

| FR-ENG-05 | Local intel first | Every shipped lookup function checks the local intel store. A match is shown as "seen in feed X" with that feed's TLP | Must |

| FR-ENG-06 | Lookup and submit are separate | `submit()` can only be reached from a function with `kind: scan`. A scan keeps `providers` empty and inherits the sources of the lookup with the same name, and it needs at least one provider that supports submit. `ravn --check` rejects a lookup that names a submit-only provider, a scan that lists its own providers, and a scan without a matching lookup | Must |

| FR-ENG-07 | Long-running jobs | `POST /v1/tasks` answers `202` with a UUIDv4 as soon as the task is planned, and the lookups run in the background. The caller follows the task with `GET /v1/tasks/{id}` and its event log — one Redis list per task under `<prefix>:events:<task id>` when `RAVN_REDIS_URL` is set (ADR-0015), so it survives a restart; otherwise the SQLite `task_events` table is the fallback. Nothing is held open for the caller | Must |

| FR-ENG-08 | Caching | Responses are cached per provider with a TTL in SQLite. Cache keys do not include the caller. `RAVN_<PROVIDER>_CACHE_TTL` overrides the default. See also FR-ENG-14 for the persistent reply cache | Must |

| FR-ENG-09 | Rate limits and backoff | Each provider has a limiter set to its documented quota. On 429, Ravn honours `Retry-After`. A circuit breaker opens after 5 consecutive failures for 60 s (configurable) | Must |

| FR-ENG-10 | Auto-disable | A provider without credentials is disabled, never called, and reported as "not configured" in its finding | Must |

| FR-ENG-11 | Asynchronous tasks with polling and an event log | A task takes `text`, an optional `tlp` and `subscribers`, and is stored in the SQLite `tasks` table. `GET /v1/tasks?state=open` lists the queued and running ones; `all`, `queued`, `running`, `finished` and `failed` widen it. `GET /v1/tasks/{id}` returns the task with a state and a result id or error per indicator. Every step is appended to the task's event log (`queued`, `started`, `target_started`, `target_finished`, `finished`, `failed`) — in Redis when `RAVN_REDIS_URL` is set, else in the `task_events` table (ADR-0015) — and `GET /v1/tasks/{id}/events?after=N&wait=S` replays it from the cursor and waits up to `wait` seconds for a new event, capped by `RAVN_EVENT_WAIT_MAX_SECONDS` (default 30). At most three lookups per task run at once, and tasks and their events are purged after `RAVN_RESULT_RETENTION`. A task created by `POST /v1/scan/{function}` has `kind: scan`, one target, and finishes when the submission is accepted; a task created by `POST /v1/tasks` has `kind: bulk` | Must |

| FR-ENG-13 | UUIDv4 identity | Every task is identified by a UUIDv4 in its `id` and in every event, and every target inside it by its own UUIDv4 in `Target.id`. No task or target is identified by a position, an array index or a vendor-side reference. The vendor's own scan id stays in the finding that reports the submission, and a `LookupResult` keeps its UUIDv7 `id` for export | Must |
| FR-ENG-12 | Subscriber publication | `config/subscribers.yaml` names each sink and its kind: `log` (one NOTICE line), `spool` (one JSON line appended to a file) or `webhook` (a POST to an `https://` URL fixed in that file). A request selects sinks by name in `subscribers`, and an unknown name is a 422. Publication happens once, when the task reaches `finished` or `failed`, and the payload is the task document. A sink that fails is logged and skipped and never fails the task. A webhook URL must start with `https://`, and `ravn --check` validates the file | Should |

| FR-ENG-14 | Persistent reply cache | When `RAVN_REDIS_URL` is set, every lookup reply — the set of findings one function produced for one indicator — is cached in Redis (ADR-0014) split into **one key per queried provider** (ADR-0016): `<prefix>:reply:lookup:<function>:<ioc type>:<ioc value>:<provider>`, with the reply key itself as a list of those provider names in lookup order, so one hash identifier returns its cached set of scans across restarts without one giant blob. A reply with at least one `ok`/`not_found` finding is cached for `RAVN_CACHE_TTL` (default 72 h); a failed lookup for `RAVN_CACHE_ERROR_TTL` (default 5 m). Every hash a source reported in a stored reply is added to the lookup index (`<prefix>:idx:<hash type>:<hash value>`, a set of provider keys), so a hash lookup that misses its own key is answered from replies that mentioned the hash. Scans are never reply-cached (ADR-0010). Keys never include the caller, and a Redis outage degrades to cache misses, never to failed lookups. Every lookup function accepts `no_cache: true` (REST body, MCP tool argument), which bypasses the caches for that call: nothing is read and nothing is written | Must |

| FR-ENG-15 | Alerting subscribers | `config/subscribers.yaml` may also name alerting sinks ([ADR-0018](adr/0018-alerting-subscribers.md)): `mattermost`, `slack`, `discord` and `teams` (incoming webhooks), `discord_app` (a bot token plus a channel id, POSTed to the fixed Discord API base) and `mqtt` (one topic published to a configured set of MQTT servers) and `ntfy` (a topic on an NTFY server, with a bearer token, with a username/password, or anonymously). No secret is ever stored in the file: each sink references the environment variable (or `/run/secrets` file) that holds it by name, the values are redacted from logs, and `ravn --check` fails when a referenced variable is unset. The chat sinks receive a sanitised, length-capped text rendering of the task document (cap 1900 chars, under Discord's 2000 limit); `mqtt` and `ntfy` carry the rendering by default and the full task document with `format: json`. Delivery is best effort: a failing sink is logged (without the URL or the secret) and skipped, and never fails the task | Should |
| FR-ENG-16 | Response subscribers with an origin | `POST /v1/tasks` and `POST /v1/scan/{function}` take an optional `origin` (`{platform: slack|mattermost|teams|discord, channel_id, message_id?, thread_id?}`), stored on the task and published with the task document (ADR-0020). The app-bot sink kinds `slack_app`, `mattermost_app`, `teams_app` and `discord_app` answer inline at that origin when it matches their platform — Slack `thread_ts`, Mattermost `root_id`, Teams Bot Framework `replyToId` (`…/activities/{message_id}`), Discord `message_reference` — and otherwise post to their configured `channel_id`. The response payload is the raw task document as JSON, sanitised and capped at 1900 chars; formatting it per platform is a later change. The bots talk only to the fixed Slack/Discord API bases or to operator-configured URLs (`server`, `url_env`); the bot token is in `token_env`. Delivery stays best effort and `ravn --check` validates the new kinds like the ADR-0018 ones | Should |



### FR-OUT: Output



| ID | Requirement | Acceptance criteria | Priority |

|---|---|---|---|

| FR-OUT-01 | Discord result layout | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |

| FR-OUT-02 | Overflow | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |

| FR-OUT-03 | No link previews | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |

| FR-OUT-04 | No mentions, escaped markdown | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |

| FR-OUT-05 | Threads | Withdrawn by [ADR-0008](adr/0008-remove-chat-interfaces.md) | — |

| FR-OUT-06 | Export | `GET /v1/results/{result_id}/{fmt}` returns the stored result with that ID as a STIX 2.1 bundle (`stix`) or a MISP event (`misp`); `json` returns it as the standard IOC response (FR-OUT-07), the same structure the lookup returned. There is no "latest" result: the ID is the only handle. An unknown result or format is a 404 | Must |

| FR-OUT-07 | Standard IOC response | Every answer about an indicator — `POST /v1/lookup/{function}`, every MCP `lookup_*` tool, and `GET /v1/results/{id}/json` — is one `LookupResponse` envelope (`src/ravn/core/output.py`, ADR-0013): `lookup`, `kind`, `targets`, per-target `results` summaries (id, ioc, query_tlp, aggregate verdict, tlp, timings) and a flat `entries` list with one object per (service, indicator). Every entry has the same base content: `service`, `service_name`, `lookup`, `kind`, `ioc`, `result_id`, `status`, `verdict`, `score`, `facts`, `tags`, `links`, `tlp`, `data` (the source's raw payload, trimmed of bloat at this output boundary per ADR-0017 — the stored result and both caches keep the entire original response), `cached`, `fetched_at`, and `error`. On failure `error` is the standard definition `{"code", "type", "message"}`: `code` is the source's HTTP status when it answered with one, else `null`; `type` is one `ErrorType` (`http`, `timeout`, `quota`, `not_configured`, `disabled`, `opsec`, `unsupported`, `circuit_open`, `unsafe_request`, `unreachable`, `parse`, `provider`, `internal`); `message` is caller-readable text. An indicator looked up by several sources appears once per source, so entries from different calls merge into one list | Must |



### FR-ACC: Access



Ravn has no access control of its own ([ADR-0006](adr/0006-open-access.md)). Who can use it is decided by `RAVN_API_TOKEN` alone.



| ID | Requirement | Acceptance criteria | Priority |

|---|---|---|---|

| FR-ACC-01 | Team definitions | Withdrawn by [ADR-0006](adr/0006-open-access.md) | — |

| FR-ACC-02 | Most specific match | Withdrawn by ADR-0006 | — |

| FR-ACC-03 | Threads use their parent | Withdrawn by ADR-0006 | — |

| FR-ACC-04 | Unmatched contexts | Withdrawn by ADR-0006 | — |

| FR-ACC-05 | Refusal | Withdrawn by ADR-0006 | — |

| FR-ACC-06 | Invocation log | Each lookup run is logged at NOTICE with the function, its kind, the IoC type, the verdict and the result ID, and each finished task with its id, indicator count and skipped count. There is no platform, guild, channel or user to record. The IoC value is logged only at INFO | Must |

| FR-ACC-07 | Reload | Withdrawn by ADR-0006 (there is no `teams.yaml` to reload) | — |

| FR-ACC-08 | Open access | Everyone who holds `RAVN_API_TOKEN` may run every function, start every task and sees every finding, whatever its TLP. A stored result can be exported by anyone who has its ID. The token is compared in constant time, and every `/v1` call is refused when it is not set | Must |



### FR-TLP: Traffic Light Protocol



What TLP is and how Ravn uses it: [architecture.md §9](architecture.md#9-traffic-light-protocol-tlp).



| ID | Requirement | Acceptance criteria | Priority |

|---|---|---|---|

| FR-TLP-01 | TLP model | TLP 2.0 labels ordered CLEAR < GREEN < AMBER < AMBER+STRICT < RED. TLP 1.0 WHITE is read as CLEAR | Must |

| FR-TLP-02 | Every result is labelled | Every `Finding` and every stored indicator has a TLP. Sources use the default in [providers.md](providers.md) unless `RAVN_<PROVIDER>_TLP` overrides it. Imported data keeps its own marking, and the most restrictive one applies when there are several | Must |

| FR-TLP-03 | Output ceiling | Withdrawn by [ADR-0006](adr/0006-open-access.md): every finding is shown, whatever its TLP | — |

| FR-TLP-04 | Query TLP | Every `/v1/lookup`, `/v1/scan` and `/v1/tasks` request takes an optional `tlp` field, and `/v1/tasks` inherits it for every lookup it runs. The default is `RAVN_DEFAULT_QUERY_TLP`. At AMBER or higher, a scan is refused and `discloses_query` providers are skipped | Must |

| FR-TLP-05 | Result label | Each result shows the most restrictive TLP among its findings with data. Rows without data do not count | Must |

| FR-TLP-06 | TLP on export | STIX exports carry TLP marking-definitions. MISP exports carry `tlp:*` tags | Must |

| FR-TLP-07 | Single enforcement point | Withdrawn by ADR-0006: there is no TLP filtering left to enforce | — |

| FR-TLP-08 | Scan OPSEC | A scan publishes the indicator to the vendor it asks, so `POST /v1/scan/{function}` is refused with 403 for any query at TLP:AMBER or higher, with a message naming the label. The refusal happens before any source is called, and it lives only in the engine. `POST /v1/lookup/{function}` is unaffected by the query TLP apart from the `discloses_query` skip | Must |



### FR-INT: Threat-intel formats



| ID | Requirement | Acceptance criteria | Priority |

|---|---|---|---|

| FR-INT-01 | STIX 2.1 import | Bundles are parsed into the intel store. Simple equality patterns are matchable. Other patterns are stored and displayed but not matched | Must |

| FR-INT-02 | STIX 2.1 export | A `LookupResult` becomes a valid STIX 2.1 bundle with SCOs, an indicator (if malicious or suspicious), notes, a Ravn identity and TLP markings. The output validates with `stix2` | Must |

| FR-INT-03 | TAXII 2.1 client | Discovery, API roots, collections, and polling with `added_after` and pagination, on the schedule in `feeds.yaml`. The cursor survives restarts | Must |

| FR-INT-04 | MITRE ATT&CK | The ATT&CK knowledge base is loaded from the ATT&CK TAXII server by a feed with `purpose: attack`, which needs a `taxii21` feed. No lookup function answers an ATT&CK ID: `attack` is no longer a function (ADR-0009), so the stored objects are not reachable through `/v1` | Must |

| FR-INT-05 | MISP API | Attribute search for any IoC: MISP is a source in every shipped lookup function. Adding events and sightings through submit is not implemented | Must (search) / Should (add) |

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

| NFR-MAINT-02 | Wheels only | Third-party dependencies install as pre-built wheels. The single exception is `shodan`, which PyPI publishes as an sdist only (exception recorded in [ADR-0003](adr/0003-sdk-policy.md)); it is built from source in the Docker image build |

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

| NFR-OPS-04 | Metrics | Prometheus `/metrics` exists but is disabled unless `RAVN_METRICS_ENABLED=true`. The counters are `ravn_lookup_runs_total`, `ravn_lookup_duration_seconds`, `ravn_job_runs_total`, `ravn_provider_calls_total` and `ravn_refusals_total` |

| NFR-OPS-05 | Delivery | GitHub Actions builds a multi-arch (amd64, arm64) image and pushes it to `ghcr.io/hackitguys/ravn` |

| NFR-OPS-06 | Config check | `ravn --check` validates the environment, the lookup files, `subscribers.yaml` and `feeds.yaml`, prints which sources the configuration enables and warns about a function whose sources are all disabled. It exits non-zero on error |



### NFR-PERF: Performance



| ID | Requirement | Acceptance criteria |

|---|---|---|

| NFR-PERF-01 | Responsiveness | With healthy providers, an `ip` lookup completes within 10 s at p95. The default overall timeout per lookup is `RAVN_LOOKUP_TIMEOUT_SECONDS` (15 s). Of the shipped functions, `ip` sets 30 s and `domain` and the `url` scan set 60 s |

