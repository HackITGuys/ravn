# Requirements

Each requirement has a stable ID. Code, tests and other docs refer to these IDs, so never reuse one: mark a dropped requirement **Withdrawn** instead.

**Priority:** **Must** = needed for v1 · **Should** = planned for v1, can slip to v1.x · **Could** = nice to have.

Design details are in [architecture.md](architecture.md). The task catalogue is in [commands.md](commands.md).

## Implementation status (v0.1)

Everything marked **Must** is implemented, except where this table says otherwise. The table also covers every **Should** and **Could** that is not done.

| ID | Status |
|---|---|
| FR-IF-04 (MCP) | Not implemented yet. `RAVN_MCP_ENABLED` only logs a warning |
| FR-ENG-07 (long-running jobs) | Nothing to wait for yet: there are no submit tasks until phase 2 |
| FR-OUT-05 (threads) | Not implemented. `extract` posts one summary message |
| FR-INT-05 (MISP add) | Search done; adding events and sightings is phase 2 |
| FR-INT-07 (MISP↔STIX via misp-stix) | Not implemented. `export` writes native MISP and STIX ([ADR-0005](adr/0005-misp-over-rest.md)) |
| FR-ACC-07 (reload on SIGHUP) | Not implemented: restart to reload `teams.yaml` |

## Functional requirements

### FR-IF: Interfaces

| ID | Requirement | Acceptance criteria | Priority |
|---|---|---|---|
| FR-IF-01 | Discord slash commands under one `/ravn` group | Every task in [commands.md](commands.md) is registered as a `/ravn` subcommand. Registration needs no privileged gateway intents | Must |
| FR-IF-02 | Discord message context-menu command "Ravn: extract & enrich" | Right-clicking a message → Apps → "Ravn: extract & enrich" behaves like `/ravn extract` on that message's text | Must |
| FR-IF-03 | REST API | `POST /v1/tasks/{task}` runs any task the caller's token allows. `GET /v1/tasks` lists them. OpenAPI is served at `/openapi.json` | Must |
| FR-IF-04 | MCP server | One MCP tool per task. Served over Streamable HTTP at `/mcp` (bearer token) and over stdio (`ravn mcp --stdio`). Team rules apply. Data from sources is returned in a labelled `untrusted_data` field | Should |
| FR-IF-05 | CLI | `ravn lookup <task> <value>` prints a text summary, or JSON with `--json`. The other subcommands are listed in [architecture.md §2](architecture.md#2-runtime-model) | Must |
| FR-IF-06 | One engine for all interfaces | Adapters contain no task logic. The same input gives the same `TaskResult` through every interface | Must |

### FR-IOC: Indicator handling

| ID | Requirement | Acceptance criteria | Priority |
|---|---|---|---|
| FR-IOC-01 | Detect IoC type | Detects IPv4, IPv6, domain, URL, MD5, SHA1, SHA256, SHA512, email, CVE, ASN, BTC and ATT&CK ID. If a value is ambiguous, Ravn asks for an explicit task instead of guessing | Must |
| FR-IOC-02 | Refang input | Accepts `hxxp(s)`, `[.]`, `(.)`, `[dot]`, `[:]`, `[@]` and similar, and normalises them before lookup | Must |
| FR-IOC-03 | Validate input | Rejects private, loopback, link-local, multicast and reserved IPs, malformed domains and hashes of the wrong length, with a localised explanation | Must |
| FR-IOC-04 | Defang output | No IoC in chat output is clickable or auto-linked | Must |
| FR-IOC-05 | Bulk extraction | `extract` removes duplicates and caps the number of IoCs at `RAVN_EXTRACT_MAX_IOCS` (default 20). The reply says how many were skipped | Must |

### FR-ENG: Enrichment engine

| ID | Requirement | Acceptance criteria | Priority |
|---|---|---|---|
| FR-ENG-01 | Declarative tasks | A task combining existing providers is added with a YAML file only. `ravn check-config` validates every task file | Must |
| FR-ENG-02 | Parallel fan-out | Providers are called concurrently, with a timeout per provider and an overall task timeout | Must |
| FR-ENG-03 | Partial results | A failed, timed-out, rate-limited or unconfigured provider never fails the whole task. The reply lists each one with its reason | Must |
| FR-ENG-04 | Verdict aggregation | Each task shows one verdict (malicious / suspicious / harmless / unknown), using its `worst` or `weighted` strategy | Must |
| FR-ENG-05 | Local intel first | Every lookup task checks the local intel store. A match is shown as "seen in feed X" with that feed's TLP | Must |
| FR-ENG-06 | Lookup and submit are separate | `submit()` can only be reached from tasks with `kind: submit`. `ravn check-config` rejects a lookup task that names a submit-only provider | Must |
| FR-ENG-07 | Long-running jobs | Ravn acknowledges within Discord's 3-second deadline. The result is posted when ready, with a maximum wait of 120 s (configurable) | Must |
| FR-ENG-08 | Caching | Responses are cached per provider with a TTL. Cache keys do not include the user. `status` shows the hit rate | Must |
| FR-ENG-09 | Rate limits and backoff | Each provider has a limiter set to its documented quota. On 429, Ravn honours `Retry-After`. A circuit breaker opens after 5 consecutive failures for 60 s (configurable) | Must |
| FR-ENG-10 | Auto-disable | A provider without credentials is disabled, never called, and shown as "not configured" in `status` | Must |

### FR-OUT: Output

| ID | Requirement | Acceptance criteria | Priority |
|---|---|---|---|
| FR-OUT-01 | Discord result layout | One embed: a verdict summary, one field per provider, deep links to provider UIs, and the result TLP in the footer | Must |
| FR-OUT-02 | Overflow | When Discord's embed limits would be exceeded (25 fields, 6 000 characters) or on request, the full result is attached as JSON | Must |
| FR-OUT-03 | No link previews | Ravn never puts URLs in message content: result data lives in its own embed, where Discord does not unfurl links. Plain-text replies are sent with embeds suppressed | Must |
| FR-OUT-04 | No mentions, escaped markdown | Every message is sent with `AllowedMentions.none()`. All untrusted values are markdown-escaped and length-limited | Must |
| FR-OUT-05 | Threads | `extract` and long-running jobs post their results in a thread under the reply | Should |
| FR-OUT-06 | Export | `export` returns the user's latest result in the channel, or a result by ID, as a STIX 2.1 bundle or a MISP event, as a file | Must |

### FR-ACC: Access control

| ID | Requirement | Acceptance criteria | Priority |
|---|---|---|---|
| FR-ACC-01 | Team definitions | `teams.yaml` defines teams with `match` (Discord `guild_ids` / `channel_ids`, `api_token_env`), `tasks` and `max_tlp` | Must |
| FR-ACC-02 | Most specific match | A channel match beats a guild match. Ties go to the first team in the file | Must |
| FR-ACC-03 | Threads use their parent | Threads and forum posts are matched by their parent channel ID | Must |
| FR-ACC-04 | Unmatched contexts | DMs and unmatched channels can only run `help` and `language` | Must |
| FR-ACC-05 | Refusal | A task the team may not use is not run. The user gets a localised ephemeral "not available here" | Must |
| FR-ACC-06 | Invocation log | Each invocation is logged at NOTICE with platform, guild, channel, user ID, team, task and IoC type. The IoC value is logged only at INFO | Must |
| FR-ACC-07 | Reload | `teams.yaml` is reloaded on `SIGHUP` without a restart | Could |

### FR-TLP: Traffic Light Protocol

What TLP is and how Ravn uses it: [architecture.md §9](architecture.md#9-traffic-light-protocol-tlp).

| ID | Requirement | Acceptance criteria | Priority |
|---|---|---|---|
| FR-TLP-01 | TLP model | TLP 2.0 labels ordered CLEAR < GREEN < AMBER < AMBER+STRICT < RED. TLP 1.0 WHITE is read as CLEAR | Must |
| FR-TLP-02 | Every result is labelled | Every `Finding` and every stored indicator has a TLP. Sources use the default in [providers.md](providers.md) unless `RAVN_<PROVIDER>_TLP` overrides it. Imported data keeps its own marking, and the most restrictive one applies when there are several | Must |
| FR-TLP-03 | Output ceiling | Findings with data above the team's `max_tlp` are withheld with a note giving their count and TLP. With `ephemeral_above_ceiling: true` they go to the requester ephemerally. Rows without data are never counted as withheld | Must |
| FR-TLP-04 | Query TLP | Every task has an optional `tlp` option. The default is the team's `default_query_tlp`, else `RAVN_DEFAULT_QUERY_TLP`. At AMBER or higher, submit tasks are refused and `discloses_query` providers are skipped | Must |
| FR-TLP-05 | Result label | Each result shows the highest TLP among the findings actually displayed | Must |
| FR-TLP-06 | TLP on export | STIX exports carry TLP marking-definitions. MISP exports carry `tlp:*` tags. Exports never include findings above the team ceiling | Must |
| FR-TLP-07 | Single enforcement point | TLP filtering happens in one engine function, covered by a decision-matrix test (finding TLP × team ceiling × ephemeral flag × query TLP × task kind) | Must |

### FR-INT: Threat-intel formats

| ID | Requirement | Acceptance criteria | Priority |
|---|---|---|---|
| FR-INT-01 | STIX 2.1 import | Bundles are parsed into the intel store. Simple equality patterns are matchable. Other patterns are stored and displayed but not matched | Must |
| FR-INT-02 | STIX 2.1 export | A `TaskResult` becomes a valid STIX 2.1 bundle with SCOs, an indicator (if malicious or suspicious), notes, a Ravn identity and TLP markings. The output validates with `stix2` | Must |
| FR-INT-03 | TAXII 2.1 client | Discovery, API roots, collections, and polling with `added_after` and pagination, on the schedule in `feeds.yaml`. The cursor survives restarts | Must |
| FR-INT-04 | MITRE ATT&CK | The ATT&CK knowledge base is loaded from the ATT&CK TAXII server, or a local STIX bundle for offline use. `attack` resolves techniques, tactics, groups and software by ID or name | Must |
| FR-INT-05 | MISP API | Attribute search for any IoC (the `misp` task and lookups). Adding events and sightings through submit tasks | Must (search) / Should (add) |
| FR-INT-06 | MISP feeds | Feeds in MISP feed format (`manifest.json` plus events) are imported into the store | Should |
| FR-INT-07 | MISP↔STIX | `export` can produce either format, using `misp-stix` for conversion | Should |
| FR-INT-08 | File import | `/ravn import` accepts an attached STIX bundle or MISP event within the size, object-count and depth limits. The `tlp` option is required for unmarked files | Should |
| FR-INT-09 | Feed status | `feeds` lists every feed with its last sync, object count and last error | Must |
| FR-INT-10 | Expiry | Indicators expire at `valid_until`, or after the feed's `max_age` (default 90 days) | Must |

### FR-I18N: Languages

| ID | Requirement | Acceptance criteria | Priority |
|---|---|---|---|
| FR-I18N-01 | Everything Ravn writes is translatable | All user-facing text comes from gettext catalogs. CI fails if the extracted template (`messages.pot`) is out of date | Must |
| FR-I18N-02 | Locales | `en` ships complete. `nb` (Norwegian Bokmål) and `es` (Spanish) catalogs exist and fall back to English for every missing string | Must |
| FR-I18N-03 | Locale precedence | User choice > Discord client locale (if available) > `RAVN_DEFAULT_LOCALE` > `en` | Must |
| FR-I18N-04 | Personal language | `/ravn language <code\|reset>` stores a per-user preference. It affects only that user and is confirmed ephemerally | Must |
| FR-I18N-05 | Localised commands | Discord command names, descriptions and option descriptions are localised through discord.py's `Translator` | Must |
| FR-I18N-06 | "Show in my language" | A button on results in shared channels re-renders the stored result ephemerally in the clicker's language | Should |
| FR-I18N-07 | Source data untouched | Values returned by sources are never machine-translated | Must |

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
| NFR-SEC-01 | Secrets | Read from env or `/run/secrets`. Redacted from logs. Never shown in chat |
| NFR-SEC-02 | No SSRF | Outbound HTTP only to the configured provider `base_urls`. User-supplied URLs and hosts are never fetched |
| NFR-SEC-03 | Untrusted data | All source and imported content is escaped, length-limited and never interpreted as markup, mentions or instructions |
| NFR-SEC-04 | Container | Runs as non-root with a read-only root filesystem. Writes only to `/data` and `/tmp` |
| NFR-SEC-05 | TLS | Certificate verification is on for every outbound call. It can be turned off per provider only for self-hosted services (MISP, Dependency-Track, FreshRSS), and doing so logs a WARNING at startup |

### NFR-OPS: Operations

| ID | Requirement | Acceptance criteria |
|---|---|---|
| NFR-OPS-01 | Log levels | RFC 5424 levels 0–7. `RAVN_LOG_LEVEL` accepts a number or a name. Default NOTICE |
| NFR-OPS-02 | Log formats | The log file is JSONL (one object per line) and rotates by size. stdout is text, or JSONL when configured |
| NFR-OPS-03 | Health | `/healthz` reports that the process is alive. `/readyz` reports that the adapters are connected and the store is reachable |
| NFR-OPS-04 | Metrics | Prometheus `/metrics` exists but is disabled unless `RAVN_METRICS_ENABLED=true` |
| NFR-OPS-05 | Delivery | GitHub Actions builds a multi-arch (amd64, arm64) image and pushes it to `ghcr.io/hackitguys/ravn` |
| NFR-OPS-06 | Config check | `ravn check-config` validates every setting and YAML file and exits non-zero on error |

### NFR-PERF: Performance

| ID | Requirement | Acceptance criteria |
|---|---|---|
| NFR-PERF-01 | Responsiveness | With healthy providers, an `ip` lookup completes within 10 s at p95. The default overall task timeout is 15 s |
