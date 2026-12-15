# Architecture decision records

Each significant decision gets a short record covering its context, the decision and its consequences. Never rewrite an accepted ADR. If a decision changes, add a new ADR that supersedes it and set the old one's status to `Superseded by ADR-NNNN`.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-ports-and-adapters.md) | Ports and adapters, one engine for every interface | Accepted, amended by 0012 |
| [0002](0002-team-level-access-and-tlp.md) | Team-level access control and TLP enforcement | Superseded by 0006 |
| [0003](0003-sdk-policy.md) | SDK policy for sources and platforms | Accepted |
| [0004](0004-stix-taxii-misp-intel-store.md) | STIX, TAXII and MISP support with a local intel store | Accepted, amended by 0005 and 0006 |
| [0005](0005-misp-over-rest.md) | MISP over its REST API; MISP↔STIX conversion deferred | Accepted |
| [0006](0006-open-access.md) | Open access: no team restrictions and no TLP ceiling | Accepted |
| [0007](0007-api-first-scope.md) | The API is the product; other interfaces are paused | Accepted, amended by 0008 |
| [0008](0008-remove-chat-interfaces.md) | Remove the chat interfaces, the CLI, MCP and i18n; prune providers | Accepted, amended by 0012 |
| [0009](0009-endpoint-families.md) | Three endpoint families: lookups, scans and tasks | Accepted, amended by 0011 |
| [0010](0010-async-tasks-and-subscribers.md) | Asynchronous tasks with an event log and configured subscribers | Accepted, amended by 0011 and 0015 |
| [0011](0011-scans-are-tasks.md) | A scan is a task, and every task and target carries a UUIDv4 | Accepted |
| [0012](0012-mcp-streamable-http.md) | MCP over Streamable HTTP: one tool per lookup function | Accepted, amended by 0013 and 0019 |
| [0013](0013-standard-ioc-response.md) | The standard IOC response: one envelope, a flat list of (service, indicator) objects with a standard error definition | Accepted, amended by 0017 and 0019 |
| [0014](0014-redis-reply-cache.md) | A persistent reply cache in Redis, keyed by indicator, with a hash lookup index and a `no_cache` override | Accepted, amended by 0016 |
| [0015](0015-redis-event-log.md) | The task event log lives in Redis (one list per task, shared client with the reply cache), with the SQLite `task_events` table as the fallback when Redis is not set | Accepted |
| [0016](0016-reply-cache-per-provider-keys.md) | The reply cache stores one key per queried provider plus an ordered manifest, not one blob per reply | Accepted |
| [0017](0017-store-the-whole-response-trim-at-the-output.md) | Store the entire original source response; trim bloat only in the `data` of the output entries | Accepted |
| [0018](0018-alerting-subscribers.md) | Alerting subscribers: chat webhooks, Discord app, MQTT and NTFY sinks, with secrets referenced from the environment | Accepted, amended by 0020 |
| [0019](0019-mcp-streaming-agent-dataset.md) | MCP tools stream each source's answer as progress notifications and return the agent dataset (deduplicated entries with provider context); MCP answers are cached, never published | Accepted |
| [0020](0020-response-subscribers-with-origin.md) | Response subscribers: app bots for Slack, Mattermost, Teams and Discord that answer inline at the task's origin with raw data | Accepted |

Template for new ADRs:

```markdown
# ADR-NNNN: <title>

- **Status:** Proposed | Accepted | Superseded by ADR-NNNN
- **Date:** YYYY-MM-DD

## Context
## Decision
## Consequences
```
