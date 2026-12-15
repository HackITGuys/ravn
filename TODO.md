# TODO

Open and planned work for Ravn, in brief. The details live elsewhere:

- requirements and their status: [docs/requirements.md](docs/requirements.md)
- sources: [docs/providers.md](docs/providers.md)

Tick an item off in the same change that does it.

## Current scope: the API (ADR-0007)

The FastAPI service is the product ([ADR-0007](docs/adr/0007-api-first-scope.md), [ADR-0008](docs/adr/0008-remove-chat-interfaces.md)). Scope and API references are in [docs/project-description.md](docs/project-description.md).

- [ X ] One endpoint per function: `/v1/lookup/{function}` for a report, `/v1/scan/{function}` for a report and, when nothing is known, a submission ([ADR-0009](docs/adr/0009-endpoint-families.md))
- [ X ] Asynchronous tasks: `POST /v1/tasks` takes a block of text, answers `202` with a UUIDv4 and is polled (FR-ENG-11, FR-ENG-07, [ADR-0010](docs/adr/0010-async-tasks-and-subscribers.md))
- [ X ] Subscribers: a finished task is published once to the `log`, `spool` and `webhook` sinks in `config/subscribers.yaml`, and to the alerting kinds of ADR-0018 (chat webhooks, a Discord app, MQTT, NTFY) (FR-ENG-12, FR-ENG-15, ADR-0010, ADR-0018)
- [ X ] Scans are tasks: `POST /v1/scan/{function}` answers `202`, is listed in `GET /v1/tasks` and is published when it finishes ([ADR-0011](docs/adr/0011-scans-are-tasks.md))
- [ X ] UUIDv4 identity: every task and every target has one, and an event refers to a target by `target_id` (FR-ENG-13, ADR-0011)
- [ X ] MCP over Streamable HTTP at `/mcp`: one tool per lookup function, built from `lookups/*.yaml` (FR-IF-09, [ADR-0012](docs/adr/0012-mcp-streamable-http.md)). Each tool streams every source's answer as a progress notification and returns the agent dataset — deduplicated entries with a per-source `context` block (FR-IF-10, [ADR-0019](docs/adr/0019-mcp-streaming-agent-dataset.md)); answers are cached but never published to subscribers, and `no_cache` bypasses
- [ X ] Response subscribers with an `origin` on tasks/scans: `slack_app`, `mattermost_app`, `teams_app` and `discord_app` answer inline at the channel/thread/message the question came from, with the raw task JSON as the payload for now (FR-ENG-16, [ADR-0020](docs/adr/0020-response-subscribers-with-origin.md))
- [ X ] `kb` indicator type, accepted by `/v1/lookup/vulnerability`. No source answers it yet, so the second half of this item waits for MSRC below
- [ ] Microsoft MSRC provider: CVE detail, affected products and KBs, and lookup by KB number
- [ ] Decide where the OpenAPI schema is published as a versioned contract
- [ ] Stream task events over a WebSocket instead of the long-poll on `GET /v1/tasks/{id}/events?after=&wait=`
- [ X ] Standardise what an MCP tool returns. Every lookup answer — REST, MCP and `GET /v1/results/{id}/json` — is now the standard IOC response: a flat `entries` list of (service, indicator) objects with a standard `error` definition ([ADR-0013](docs/adr/0013-standard-ioc-response.md), FR-OUT-07)
- [ ] Scans and tasks over MCP, so an assistant can submit an indicator. Needs a decision about how it follows the event log ([ADR-0011](docs/adr/0011-scans-are-tasks.md))

## Removed, and not coming back

Gone on purpose, with the ADR that did it. Do not re-add them.

- The `task` function family, `POST /v1/extract`, and the per-function task endpoints `POST /v1/tasks/{task}` and `GET /v1/tasks/{task}`. A function is `/v1/lookup` or `/v1/scan`, and bulk work is `POST /v1/tasks` ([ADR-0009](docs/adr/0009-endpoint-families.md))
- `attack`, `misp` and `c99` as tasks. ATT&CK is a feed (`purpose: attack`), MISP is a source in every shipped function, and c99 is eight providers that keep their credentials, quotas and rate limits (ADR-0009)
- `RAVN_TASKS_DIR`, `tasks/`, `RAVN_EXTRACT_MAX_IOCS` and `RAVN_TASK_TIMEOUT_SECONDS`; they are `RAVN_LOOKUPS_DIR`, `lookups/`, `RAVN_TASK_MAX_IOCS` and `RAVN_LOOKUP_TIMEOUT_SECONDS` now ([ADR-0009](docs/adr/0009-endpoint-families.md), [ADR-0010](docs/adr/0010-async-tasks-and-subscribers.md))
- The Discord interface and the MCP *stub*, with their settings (`RAVN_DISCORD_*`, `RAVN_MCP_ENABLED`, `RAVN_DEFAULT_LOCALE`, `RAVN_JOB_MAX_WAIT_SECONDS`, `RAVN_GREYNOISE_API_KEY`) and the sources only they used: RDAP, crt.sh, CIRCL hashlookup, the Tor and cloud datasets ([ADR-0008](docs/adr/0008-remove-chat-interfaces.md)). The MCP adapter that exists now is new code with no settings ([ADR-0012](docs/adr/0012-mcp-streamable-http.md))
- Positional references to a task or an indicator, such as `index` in an event payload. The UUIDv4 `target_id` replaces them ([ADR-0011](docs/adr/0011-scans-are-tasks.md))

## Missing, or opened by the endpoint refactor

- [ ] Scan tasks finish on submission ([ADR-0011](docs/adr/0011-scans-are-tasks.md)). Poll urlscan.io and VirusTotal for the finished report and append it to the task, so a caller can wait for the verdict and not only for the scan id
- [ ] MISP: add events and sightings through a scan function (FR-INT-05). MISP is a source today; this is a function of its own with a `submit` block, plus a provider that writes
- [ ] MISP↔STIX conversion with misp-stix (FR-INT-07, [ADR-0005](docs/adr/0005-misp-over-rest.md))
- [ ] Decide whether a queue sink (NATS or Redis) earns its place as a subscriber kind before a partner asks. `log`, `spool`, `webhook` and the alerting kinds of ADR-0018 are implemented
- [ ] Have I Been Pwned provider (paid key, TLP AMBER for personal data). Catalogued in [providers.md](docs/providers.md) only
- [ ] CriminalIP provider. Catalogued in [providers.md](docs/providers.md) only
- [ ] `c99_phone` and `c99_waf` are implemented and listed by `GET /providers`, but no function asks them. Give them a function or delete them

## Not verified yet

- [ ] First CI run: Docker image build and GHCR push. The image has never been built locally
- [ ] Live responses on the new submit paths, where the tests use recorded fixtures only: urlscan.io private scan, VirusTotal URL and file analysis, urlquery.net report
- [ ] VulnCheck KEV endpoint and response fields
- [ ] YARAify response shape
- [ ] OTX encoding of URL values
- [ ] Quotas and links marked TODO in [docs/providers.md](docs/providers.md)
- [ ] c99 response shapes: the parsers in `src/ravn/providers/c99.py` are deliberately tolerant and have not been checked against a live key

## Intel ingest and search

Today the local store holds only what the configured feeds deliver, and it matches exact values only. Until the MISP work below starts, Ravn keeps its own SQLite store.

- [ ] Feed type for plain lists and CSV (abuse.ch exports, Feodo Tracker, Spamhaus DROP, …)
- [ ] CIDR indicators in the store, for netblock lists and partner ranges
- [ ] Keep TAXII context objects (actors, malware, relationships), so a hit can say "linked to X"
- [ ] Feed discovery: list a TAXII server's API roots and collections

### Later: MISP as the intel hub

This waits until the team knows MISP well enough to run it. The idea: MISP ingests and parses the feeds, and Ravn asks MISP. MISP already handles feed formats, correlation, warninglists and sightings.

- [ ] Set up MISP as the hub and record the decision in a new ADR
- [ ] MISP lookups: add warninglist hits (`/warninglists/checkValue`), sightings, the number of correlating events, and feed-cache search
- [ ] Incremental MISP API sync: a timestamp cursor instead of re-pulling `last: 30d` every time
- [ ] Perhaps: forward polled TAXII objects into MISP. Ravn would then write to MISP, so this needs its own ADR
- [ ] Alternatives: OpenCTI if partners mostly share over TAXII. ClickHouse only for high-volume data such as passive DNS or sensor logs. (Redis is now in use as the shared reply cache and the task event log — ADR-0014/0015/0016 — not as a queue or broker.)

## Phase 2: functions

- [ X ] urlscan.io private scan and VirusTotal URL analysis, as `/v1/scan/url` (ADR-0011)
- [ X ] urlquery.net report lookup, in the `url` function and as a provider
- [ ] `btc`: ransomwhe.re
- [ ] `ransomware`: Malpedia, ATT&CK, ThreatFox
- [ ] `news`: FreshRSS

## Phase 2: sources

- [ ] IP and domain: ipinfo `max`
- [ ] Passive DNS: CIRCL Passive DNS, mnemonic PassiveDNS
- [ ] URLs: abuse.ch Hunting
- [ ] Malware: Malpedia, ransomwhe.re
- [ ] Vulnerabilities: CIRCL Vulnerability-Lookup, GitHub Advisory Database, Dependency-Track
- [ ] Other: FreshRSS

## Security and operations

- [ ] Audit log: an append-only record of who queried what, where and when
- [ ] Image vulnerability scan, SBOM and image signing in CI
- [ ] Remote syslog output
