# Architecture decision records

Each significant decision gets a short record covering its context, the decision and its consequences. Never rewrite an accepted ADR. If a decision changes, add a new ADR that supersedes it and set the old one's status to `Superseded by ADR-NNNN`.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-ports-and-adapters.md) | Ports and adapters, one engine for every interface | Accepted, amended by 0012 |
| [0002](0002-team-level-access-and-tlp.md) | Team-level access control and TLP enforcement | Superseded by 0006 |
| [0003](0003-sdk-policy.md) | SDK policy for sources and platforms | Superseded by 0022 |
| [0004](0004-stix-taxii-misp-intel-store.md) | STIX, TAXII and MISP support with a local intel store | Superseded by 0022 |
| [0005](0005-misp-over-rest.md) | MISP over its REST API; MISP↔STIX conversion deferred | Superseded by 0022 |
| [0006](0006-open-access.md) | Open access: no team restrictions and no TLP ceiling | Superseded by 0024 |
| [0007](0007-api-first-scope.md) | The API is the product; other interfaces are paused | Accepted, amended by 0008 |
| [0008](0008-remove-chat-interfaces.md) | Remove the chat interfaces, the CLI, MCP and i18n; prune providers | Accepted, amended by 0012 |
| [0009](0009-endpoint-families.md) | Three endpoint families: lookups, scans and tasks | Superseded by 0022 |
| [0010](0010-async-tasks-and-subscribers.md) | Asynchronous tasks with an event log and configured subscribers | Superseded by 0022 (event log kept, subscribers removed); ADR-0015 still governs the log |
| [0011](0011-scans-are-tasks.md) | A scan is a task, and every task and target carries a UUIDv4 | Amended by 0022 (scan family removed; UUIDv4 identity kept) |
| [0012](0012-mcp-streamable-http.md) | MCP over Streamable HTTP: one tool per lookup function | Accepted, amended by 0022 |
| [0013](0013-standard-ioc-response.md) | The standard IOC response: one envelope, a flat list of (service, indicator) objects with a standard error definition | Superseded by 0022 |
| [0014](0014-redis-reply-cache.md) | A persistent reply cache in Redis, keyed by indicator, with a hash lookup index and a `no_cache` override | Superseded by 0022 |
| [0015](0015-redis-event-log.md) | The task event log lives in Redis (one list per task), with the SQLite `task_events` table as the fallback when Redis is not set | Accepted |
| [0016](0016-reply-cache-per-provider-keys.md) | The reply cache stores one key per queried provider plus an ordered manifest, not one blob per reply | Superseded by 0022 |
| [0017](0017-store-the-whole-response-trim-at-the-output.md) | Store the entire original source response; trim bloat only in the `data` of the output entries | Superseded by 0022 |
| [0018](0018-alerting-subscribers.md) | Alerting subscribers: chat webhooks, Discord app, MQTT and NTFY sinks, with secrets referenced from the environment | Superseded by 0022 |
| [0019](0019-mcp-streaming-agent-dataset.md) | MCP tools stream each source's answer as progress notifications and return the agent dataset | Superseded by 0022 |
| [0020](0020-response-subscribers-with-origin.md) | Response subscribers: app bots that answer inline at the task's origin | Superseded by 0022 |
| [0021](0021-purl-libraries-digest-images.md) | PURL-named libraries, digest-pinned images | Accepted |
| [0022](0022-remove-providers-feeds-subscribers.md) | Remove providers, feeds and subscribers; bots own them; a per-call callback URL becomes a shared secret | Accepted, amended by 0028 (providers return, centralised; feeds/alerting stay with bots) |
| [0023](0023-api-token-management.md) | API token management: a managed admin secret generates and revokes bearer tokens | Accepted |
| [0024](0024-drop-tlp.md) | Drop TLP: Ravn fetches and returns lookups; labels live with the bots | Accepted |
| [0025](0025-fire-and-forget-bots-lookup-cache.md) | Fire-and-forget bots: per-indicator lookup cache, per-function serialization, piece-by-piece callbacks; stored results removed; MCP stays on Streamable HTTP | Accepted |
| [0026](0026-signed-bot-credentials.md) | Signed bot credentials: bearer tokens and unique webhook URLs issued with the admin secret, 1–365 days or forever | Accepted, amended by 0027 (ML-DSA-65 keys instead of Ed25519) |
| [0027](0027-pq-signing-keys-mldsa.md) | Post-quantum signing keys: ML-DSA-65 (FIPS 204); ML-KEM/Kyber is a KEM, not a signature scheme | Accepted |
| [0028](0028-centralised-providers.md) | Centralised providers return: Ravn holds the service keys and performs the queries | Accepted, amended by 0029 (library-backed providers for malpedia/virustotal/shodan) |
| [0029](0029-provider-libraries-for-complex-apis.md) | Provider implementation strategy: declarative REST by default, official client libraries for complex APIs | Accepted |
| [0030](0030-per-provider-calls-and-whole-cidr-lookups.md) | Per-provider calls on REST/bot/MCP and whole-CIDR lookups (one range query by default, `explode` to expand) | Accepted |

Template for new ADRs:

```markdown
# ADR-NNNN: <title>

- **Status:** Proposed | Accepted | Superseded by ADR-NNNN
- **Date:** YYYY-MM-DD

## Context
## Decision
## Consequences
```
