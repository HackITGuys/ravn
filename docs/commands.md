# Lookup, scan and task endpoints

Ravn has one surface with two front ends: the REST API, and an MCP endpoint on the same app for
assistants ([ADR-0012](adr/0012-mcp-streamable-http.md)). The REST API exposes three families of
endpoint, and the names are not interchangeable ([ADR-0009](adr/0009-endpoint-families.md)):

| Family | Endpoint | What it is |
|---|---|---|
| Lookup | `POST /v1/lookup/{function}` | One question about one indicator, answered before the response returns |
| Scan | `POST /v1/scan/{function}` | The same question, and a submission to a source when no source had a report. Answers `202` with a task |
| Task | `POST /v1/tasks` | A background job over a block of text, answered later ([ADR-0010](adr/0010-async-tasks-and-subscribers.md)) |

A *lookup function* is a YAML file in `lookups/`
([configuration.md](configuration.md#lookup-files)). Six ship with Ravn: five lookups (`ip`,
`domain`, `url`, `hash`, `vulnerability`) and one scan (`url`). Operators can add or override
them through `RAVN_LOOKUPS_DIR`.

## Running a lookup

```text
POST /v1/lookup/ip          {"value": "8.8.8.8", "tlp": "green"}
Authorization: Bearer $RAVN_API_TOKEN
```

The response is the **standard IOC response** ([ADR-0013](adr/0013-standard-ioc-response.md),
[architecture.md §4 and §16](architecture.md#4-data-model)):

- `lookup`, `kind`: which function answered, and whether it was a lookup or a scan
- `targets`: how many indicators were looked up — 1, except for a CIDR block or a range
- `results`: one summary per target, each with:
  - `id`: UUIDv7, the handle for export
  - `ioc` (`type`, `value`, `original`), `query_tlp`
  - the aggregate `verdict` and `tlp`, `started_at`, `finished_at`
- `entries`: the flat list of objects, **one per (service, indicator)** — one per source, plus
  one per MISP TLP and one per intel feed. Every entry has the same fields: what was looked up
  (`service`, `service_name`, `lookup`, `kind`, `ioc`, `result_id`) and the result that service
  got (`status`, `verdict`, `score`, `facts`, `tags`, `links`, `tlp`, the raw `data` payload,
  `cached`, `fetched_at`), plus `error` when the lookup failed.

An indicator asked of several sources appears once per source, so `entries` grows with both
axes: two hashes asked of five sources produce ten entries. Because every entry carries its own
`service` and `ioc`, entries from different calls can be merged into one list.

**Errors.** An entry whose lookup failed has `error` set to the standard error definition
`{"code": …, "type": …, "message": …}`: `code` is the HTTP status the source answered with
(`null` when the failure never reached a source), `type` is one of `http`, `timeout`, `quota`,
`not_configured`, `disabled`, `opsec`, `unsupported`, `circuit_open`, `unsafe_request`,
`unreachable`, `parse`, `provider`, `internal`, and `message` is the caller-readable text.

The envelope is always a list under `entries`, even for one indicator, because `/lookup/ip`
can return several targets. A caller that expects one result reads `results[0]`.

**Errors:**

| Status | Cause |
|---|---|
| 401 | The bearer token is missing or wrong, or `RAVN_API_TOKEN` is not set |
| 403 | The query TLP refuses a scan |
| 404 | The function does not exist, or `GET /v1/results/{id}/{fmt}` names an unknown result or format |
| 422 | The value is not a valid indicator for that function, is a private or reserved address, expands to more addresses than `RAVN_CIDR_MAX_ADDRESSES`, or `tlp` is not a TLP label |

## Reading a function

```text
GET /v1/lookups                  # every function: name, kind, description, accepts
GET /v1/lookup/ip                # one lookup, in full
GET /v1/scan/url                 # one scan, in full
Authorization: Bearer $RAVN_API_TOKEN
```

A single function is returned exactly as its YAML file declares it, for a caller that wants to
know what it accepts and which sources it asks before running it:

| Field | Meaning |
|---|---|
| `name`, `kind`, `description`, `accepts` | The same values as in `GET /v1/lookups` |
| `timeout_seconds` | The function's own timeout. `null` means `RAVN_LOOKUP_TIMEOUT_SECONDS` applies |
| `verdict.strategy`, `verdict.weights` | How the source verdicts are combined (`worst` or `weighted`) |
| `providers[]` | The sources of the lookup pass, in the order they are asked: `name`, `params`, `optional` |
| `submit[]` | Scan functions only: the sources that may be asked for a new scan |

```json
{
  "name": "ip", "kind": "lookup", "description": "Enrich an IP address, a CIDR block or a range",
  "accepts": ["ipv4", "ipv6"], "timeout_seconds": 30.0,
  "verdict": {"strategy": "worst", "weights": {}},
  "providers": [
    {"name": "local_intel", "params": {}, "optional": false},
    {"name": "abuseipdb", "params": {"max_age_days": 90}, "optional": false}
  ],
  "submit": []
}
```

Every declared source is listed, whether or not its credentials are configured: a source
without credentials is disabled at runtime, and the result says so. `GET` runs nothing and
asks no source. The file name (`lookups/ip.yaml`) is not part of the answer. A name that is
not loaded is a 404.

## The six functions

The **Sources** column lists the providers in each file, in the order they are asked.
`local_intel` is the local intel store (TAXII, MISP feeds and imports); `misp` is our MISP
instance. Per-source defaults, including the TLP of its results, are in
[providers.md](providers.md).

| Function | Endpoint | Accepts | Sources |
|---|---|---|---|
| `ip` | `POST /v1/lookup/ip` | ipv4, ipv6, CIDR block, `a-b` range | local_intel, abuseipdb (`max_age_days` 90), ipinfo, shodan, abusech_threatfox, abusech_urlhaus, otx, misp, c99_ip_reputation, c99_ip2domains, c99_tor |
| `domain` | `POST /v1/lookup/domain` | domain | local_intel, abusech_urlhaus, abusech_threatfox, virustotal, urlscan, otx, misp, c99_subdomains, c99_whois, c99_host2ip |
| `url` | `POST /v1/lookup/url` | url | local_intel, abusech_urlhaus, abusech_threatfox, virustotal, urlscan, urlquery, otx, misp |
| `url` (scan) | `POST /v1/scan/url` | url | runs the `url` lookup, then submits to urlscan and virustotal when nothing was found |
| `hash` | `POST /v1/lookup/hash` | md5, sha1, sha256, sha512 | local_intel, virustotal, abusech_malwarebazaar, abusech_yaraify, abusech_threatfox, otx, misp |
| `vulnerability` | `POST /v1/lookup/vulnerability` | cve, kb | nvd, cisa_kev, vulncheck, epss, otx, misp, local_intel |

Notes that matter in practice:

- **`domain` returns subdomains and does not enrich them.** `c99_subdomains` lists the hosts
  it finds as facts; Ravn never looks them up in turn, so one domain request stays one
  domain request however many hosts come back.
- **`ip` accepts one address, a CIDR block or an `a-b` range.** A block or range expands to at
  most `RAVN_CIDR_MAX_ADDRESSES` addresses (default 16) and returns one result per address. A
  larger block is a 422, never a partial answer.
- **`vulnerability` answers CVEs; KB numbers are accepted but no source can answer them yet.**
  The MSRC provider that would is not in the registry (`TODO.md`).
- **The c99 sources cost one credit per call.** They are part of `ip` and `domain`, not a
  separate endpoint, because they are sources. An operator without a c99 budget disables them
  with `RAVN_PROVIDERS_DISABLED` ([configuration.md](configuration.md)).
- **`url` reads reports; `scan/url` submits.** `/lookup/url` never sends the URL anywhere new.
- **There is no `attack` or `misp` function.** ATT&CK and MISP are sources other functions
  ask, not questions of their own.

## Scans

A scan is a task ([ADR-0011](adr/0011-scans-are-tasks.md)): it answers `202` at once and the
work shows up in `GET /v1/tasks` like any other task.

```text
POST /v1/scan/url
{"value": "https://example.com/login", "tlp": "green", "subscribers": ["siem"]}
→ 202
{"id": "0f8c…", "kind": "scan", "state": "queued", "targets": [ { "id": "a1b2…", … } ]}
```

The task runs the lookup function that shares its name, then decides:

- **A source had a report** (any finding with status `ok`): nothing is submitted. The task
  finishes with the lookup's result.
- **Nothing was found:** Ravn submits the indicator to each `submit` source and appends those
  findings to the same result, so the verdict covers both passes.

The task finishes as soon as the submission is accepted. Ravn does not poll the vendor for the
finished scan: the finding carries the vendor's own scan id and a link to its result page, and
chasing that is your decision.

Submitting publishes the indicator to the vendor. urlscan.io scans are `private` by default
(`RAVN_URLSCAN_DEFAULT_VISIBILITY`); VirusTotal file upload stays off unless
`RAVN_VIRUSTOTAL_ALLOW_UPLOAD=true`. Because a scan discloses the indicator, it is refused for
queries at TLP:AMBER or higher.

Everything is validated before the task exists: an unknown function is a 404, an indicator the
function does not accept is a 422, and a refused query is a 403. A scan takes one indicator;
only `/lookup/ip` expands a CIDR block or a range.

## The `tlp` field

Every lookup, scan and task takes an optional `tlp` field. It labels **your question**, not
the answer.

- **CLEAR or GREEN** (the default comes from `RAVN_DEFAULT_QUERY_TLP`, which defaults to
  `green`): every configured source may be asked.
- **AMBER, AMBER+STRICT or RED:**
  - Ravn only uses sources that do not publish what they are asked.
  - Scans are refused outright: `POST /v1/scan/{function}` answers 403.

  Use this for indicators from an ongoing investigation that must not reach the adversary.

**Results carry TLP too.** Each source's results have a TLP label ([providers.md](providers.md)),
and every result is returned, TLP:RED included ([ADR-0006](adr/0006-open-access.md)).
`LookupResult.tlp` is the most restrictive label among the findings with data, so you can see
at a glance how far you may share the result.
[architecture.md §9](architecture.md#9-traffic-light-protocol-tlp) explains TLP in full.

## The `no_cache` field

Every lookup and scan takes an optional `no_cache` field (default `false`). With
`no_cache: true` the call bypasses the caches entirely — nothing is read from them and
nothing is written to them — so the sources are asked again:

```text
POST /v1/lookup/hash          {"value": "d41d8cd98f00b204e9800998ecf8427e", "no_cache": true}
```

Replies are otherwise cached in Redis when `RAVN_REDIS_URL` is set: one indicator (for
example one MD5 hash) maps to its cached set of scans, stored as **one key per queried
provider** with the reply key as an ordered manifest of them, valid replies for
`RAVN_CACHE_TTL` (72 h by default), failed lookups for `RAVN_CACHE_ERROR_TTL` (5 m). Hash
values a source reports inside a reply are indexed, so a hash that was only seen in a reply
can be answered from the cache too. Entries served from the cache carry `cached: true`
([ADR-0014](adr/0014-redis-reply-cache.md), [ADR-0016](adr/0016-reply-cache-per-provider-keys.md), FR-ENG-14).

The `data` field of every entry is the source's payload trimmed of bloat at the output
boundary; the stored result and both caches keep the entire original response
([ADR-0017](adr/0017-store-the-whole-response-trim-at-the-output.md)).

## MCP tools

The same lookups are reachable over MCP, so an assistant can ask them without an HTTP client
([architecture.md §15](architecture.md#15-mcp-over-streamable-http), [ADR-0012](adr/0012-mcp-streamable-http.md)).

```text
POST http://ravn:8080/mcp
Authorization: Bearer $RAVN_API_TOKEN
```

The endpoint speaks **Streamable HTTP** and needs the same bearer token as `/v1`; without it,
every request is a 401. There is one tool per lookup function, named `lookup_<function>`, built
from `lookups/*.yaml` at startup: five tools ship today — `lookup_ip`, `lookup_domain`,
`lookup_url`, `lookup_hash`, `lookup_vulnerability`. An operator's extra function in
`RAVN_LOOKUPS_DIR` becomes a tool on the next start, and `tools/list` is how a client discovers
the current names.

Each tool takes the fields `POST /v1/lookup/{function}` takes:

| Argument | Meaning |
|---|---|
| `value` | The indicator. `lookup_ip` also takes a CIDR block or an `a-b` range and expands it |
| `tlp` | Optional OPSEC label of the question, as in [The `tlp` field](#the-tlp-field) |
| `no_cache` | Optional. Bypass the caches for this call, as in [The `no_cache` field](#the-no_cache-field) |

A call runs the same engine as the REST lookup — same input parsing, CIDR expansion, OPSEC check,
caches, providers and stored result — but two things differ from the REST answer
([ADR-0019](adr/0019-mcp-streaming-agent-dataset.md)):

- **While the sources answer, each one is streamed** as a `notifications/progress` notification
  whose message is that source's entry (without `result_id`, which only exists once the result
  is stored). An agent reading the stream sees each source's answer the moment it arrives; a
  client that sent no progress token gets no notifications and the same final result.
- **The tool's result is the agent dataset**: the standard envelope (`lookup`, `kind`,
  `targets`, `results`) whose `entries` are deduplicated (facts by label+value, tags, links) and
  carry a `context` block per entry — the source's `about` line (what it looked up), the
  verdict severity meaning (`malicious > suspicious > harmless > unknown`, plus how the
  aggregate verdict is computed) and the source's `score_meaning` (what its 0–100 score
  means, e.g. AbuseIPDB's abuse confidence percentage). Writing the answer to the user from this
  data is the model's job.

A tool answer is cached and stored like any lookup, but it is never sent to a subscriber feed —
only tasks publish ([ADR-0010](adr/0010-async-tasks-and-subscribers.md)) — and
`no_cache: true` skips the caches for that call entirely.

The entry shape (every entry carries `context` in addition to these fields):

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

- `entries` is the flat list of objects, one per (service, indicator): a block or a range gives
  one result per address, and each of those one entry per source.
- Every entry has the same fields: `service` and `ioc` mark what the object is about; `status`,
  `verdict`, `score`, `facts`, `tags`, `links`, `tlp` and `data` are the result that source got;
  `result_id` traces the stored result; `context` explains what the source looked up and what its
  `verdict` and `score` mean (ADR-0019).
- `data` is exactly what the source returned, untrusted and unmodified. An entry whose lookup
  failed carries the standard error definition in `error` — `{"code", "type", "message"}`, the
  HTTP status when the source answered with one, else `null`; the `type` values are listed under
  [Running a lookup](#running-a-lookup).
- `results` carries the same aggregation the REST API does: one aggregate `verdict` and `tlp` per
  indicator. The REST `POST /v1/lookup/{function}` keeps returning the standard IOC response
  without `context` ([ADR-0013](adr/0013-standard-ioc-response.md)); only the MCP tools return
  the dataset.

Bad input is a tool error rather than a crash: a private or reserved address, an indicator the
function does not accept, a block past `RAVN_CIDR_MAX_ADDRESSES` or an unknown `tlp` label comes
back with the text the REST API puts in its 422.

Scans and tasks are not tools. A scan is a task ([ADR-0011](adr/0011-scans-are-tasks.md)) and a
tool call is answered before it returns, so an assistant that must submit an indicator calls
`POST /v1/scan/{function}`.

## Tasks

A task is asynchronous: it takes a block of text, enriches every indicator it finds in the
background, and hands back an id at once.

```text
POST /v1/tasks
{"text": "8.8.8.8, evil[.]example, CVE-2024-3400", "tlp": "green", "subscribers": ["siem"]}
→ 202
{"id": "0f8c…", "state": "queued", "created_at": "…", "targets": [ … ], "skipped": 0}
```

The body is a text with indicators separated by commas, spaces, semicolons, pipes or
newlines. Ravn extracts them the same way for every task, deduplicates them, and maps each
one to the function that accepts its type. Mapping is best effort:

- **An indicator a function accepts** becomes a target that runs that lookup.
- **An indicator no function accepts** (an email address or a Bitcoin address today) becomes a
  target with state `unsupported` and a reason. It does not fail the task.
- **Indicators beyond `RAVN_TASK_MAX_IOCS`** (default 20) are counted in `skipped`.

The id is a UUIDv4. The results carry their own UUIDv7 ids, so they remain exportable after
the task is finished.

### Following a task

```text
GET /v1/tasks                        # the open ones; ?state=all, running, finished, failed …
GET /v1/tasks/{id}                   # one task, with per-indicator state and result ids
GET /v1/tasks/{id}/events            # the event log from the start
GET /v1/tasks/{id}/events?after=12&wait=30
```

`GET /v1/tasks` lists tasks that are still going. `?state=` accepts `open` (the default),
`all`, `queued`, `running`, `finished` and `failed`.

`GET /v1/tasks/{id}` is the task document: `id`, `kind` (`bulk` or `scan`), `state`,
`created_at`, `started_at`, `finished_at`, `query_tlp`, the `text` you sent (empty for a scan),
`skipped`, `counts` per state, and one entry per target:

| Target field | Meaning |
|---|---|
| `id` | UUIDv4. The target's own handle, and what every event refers to |
| `value`, `ioc_type` | The indicator, normalised |
| `lookup` | The function that answers it, or `null` when none does |
| `state` | `pending`, `running`, `finished`, `unsupported` or `failed` |
| `result_id` | The `LookupResult` id once the lookup finished, for `GET /v1/results/{id}/{fmt}` |
| `error` | Why it did not run, for `unsupported` and `failed` |

`GET /v1/tasks/{id}/events` replays the task's event log: `queued`, `started`,
`target_started`, `target_finished`, `finished`, `failed`. The opening events (`queued`,
`started`) carry the task's `kind` and target count; the target events carry `target_id`,
`lookup`, `ioc_type`, `value` and, once settled, `state`, `result_id` and `error`. There is no
numeric index: a target is identified by its
UUIDv4, so an event stays meaningful on its own. Hash targets run one at a time first, so the
sibling hashes of one file share one result; the other targets run concurrently, so their
events interleave; an indicator no function accepts never starts, so it gets a `target_finished`
with `state: unsupported` and no `target_started`.

Pass `after` with the `next_seq` of the previous page to read only what is new, and `wait`
(seconds, at most `RAVN_EVENT_WAIT_MAX_SECONDS`) to hold the request open until an event
arrives or the wait expires. That is the subscriber's read side today; a WebSocket stream over
the same log is on the TODO list. The log lives in Redis — one list per task, so it survives a
restart — when `RAVN_REDIS_URL` is set; otherwise it falls back to the SQLite `task_events`
table ([ADR-0015](adr/0015-redis-event-log.md)).

A finished scan is published the same way: `target_finished` carries the id of the result the
scan produced, and `finished` closes the task.

### Subscribers

`"subscribers": ["siem"]` publishes the finished task to the sinks an operator configured in
`config/subscribers.yaml` ([configuration.md](configuration.md#subscribers)) — log, spool,
generic webhook and the alerting kinds (Mattermost, Slack, Discord, Teams, a Discord app, MQTT,
NTFY; [ADR-0018](adr/0018-alerting-subscribers.md)). Both `POST
/v1/tasks` and `POST /v1/scan/{function}` accept it; a name that is not configured is a 422. A
sink that cannot be reached is logged and skipped; it never fails the task.

Both endpoints also take an optional `origin` — where a bot asked from — which is stored on the
task and published with it ([ADR-0020](adr/0020-response-subscribers-with-origin.md)):

```text
POST /v1/tasks
{"text": "8.8.8.8", "subscribers": ["teamsbot"],
 "origin": {"platform": "teams", "channel_id": "19:…@thread.tacv2",
             "message_id": "1370…", "thread_id": "1369…"}}
```

The response kinds `slack_app`, `mattermost_app`, `teams_app` and `discord_app` post as bots; when
the task's origin matches their platform they answer **inline as a reply to the origin's
message** (Slack `thread_ts`, Mattermost `root_id`, Teams Bot Framework
`…/activities/{message_id}`, Discord `message_reference`), so the answer shows up next to the
question — including for a finished scan task. Without a matching origin they post to their
configured `channel_id`. The payload is the raw task document as JSON for now; formatting is a
later change. Lookups (REST or MCP) are never published to any subscriber.

## Export and retrieval

```text
GET /v1/results/{id}/json
GET /v1/results/{id}/stix
GET /v1/results/{id}/misp
```

- `json` returns the stored result as **the standard IOC response**
  ([ADR-0013](adr/0013-standard-ioc-response.md)) — the same structure the lookup returned, so
  retrieving the fetched data (this is what bots and subscribers read after a task's
  `target_finished` event) needs no second shape to learn.
- `stix` returns it as a STIX 2.1 bundle, `misp` as a MISP event.

Results are kept for `RAVN_RESULT_RETENTION` (default 24 h), and so are tasks and their
events (the event log's Redis keys carry the same retention as their TTL).
There is no "latest result" route: the ID from the lookup result (in the `results` summaries,
each `entry`'s `result_id`, or a task target's `result_id`) is the only handle. An unknown ID or
format is a 404.

## Example

The addresses below are public documentation addresses from a resolver's own range, because
private and reserved addresses are refused.

```text
POST /v1/lookup/ip  {"value": "8.8.8[.]8", "tlp": "amber"}
→ 200  results[0] id 019a…, lookup ip, verdict malicious, tlp amber
       abuseipdb        malicious, score 100, 1254 reports
       ipinfo           AS15169 Google LLC, US
       shodan           ports 53, 443, no known vulnerabilities
       abusech_threatfox botnet_cc, Mirai
       otx              seen in 3 pulses
       local_intel      seen in feed partner-taxii (TLP:AMBER)
```

- The indicator is accepted in defanged form and normalised.
- Each finding keeps its source's TLP; the assembled result is labelled with the most
  restrictive one.
- Labels written by Ravn are English. Values returned by a source are returned as received.
