# Task catalogue

Every task is a **task file**: a YAML file in `tasks/` ([configuration.md](configuration.md#task-files)). Tasks are not commands. Ravn has one interface: the REST API. A task is the `{task}` in `POST /v1/tasks/{task}` and in `GET /v1/tasks/{task}`.

Eight tasks ship with Ravn, all `kind: lookup`: `ip`, `domain`, `url`, `hash`, `cve`, `attack`, `misp` and `c99`. Operators can add or override tasks through `RAVN_TASKS_DIR`. `GET /v1/tasks` lists the tasks that are loaded, with their kind, description and accepted IoC types. `GET /v1/tasks/{task}` returns one of them in full.

```text
POST /v1/tasks/ip          {"value": "203.0.113.42", "tlp": "green"}
Authorization: Bearer $RAVN_API_TOKEN
```

The response is a `TaskResult` ([architecture.md §4](architecture.md#4-data-model)):

- `id`: UUIDv7, the handle for export
- `task`, `ioc` (`type`, `value`, `original`), `request` (`task`, `query_tlp`)
- `findings`: one per provider, plus one per MISP TLP and one per intel feed
- `verdict`, `tlp`, `started_at`, `finished_at`

**Errors:**

| Status | Cause |
|---|---|
| 401 | The bearer token is missing or wrong, or `RAVN_API_TOKEN` is not set |
| 403 | The task name is not a loaded task, or the query TLP refuses a submit task |
| 404 | `GET /v1/tasks/{task}` or `GET /v1/results/{id}/{fmt}` names something that does not exist |
| 422 | The value is not a valid IoC for that task, is a private or reserved IP, or `tlp` is not a TLP label |

## Reading one task

```text
GET /v1/tasks/ip
Authorization: Bearer $RAVN_API_TOKEN
```

Returns the task exactly as its YAML file declares it, for a caller that wants to know what a task accepts and which sources it asks before running it:

| Field | Meaning |
|---|---|
| `name`, `kind`, `description`, `accepts` | The same values as in `GET /v1/tasks` |
| `timeout_seconds` | The task's own timeout. `null` means `RAVN_TASK_TIMEOUT_SECONDS` applies |
| `verdict.strategy`, `verdict.weights` | How the source verdicts are combined (`worst` or `weighted`) |
| `providers[]` | The sources, in the order they are asked: `name`, `params` and `optional` |

```json
{
  "name": "ip", "kind": "lookup", "description": "Enrich an IP address",
  "accepts": ["ipv4", "ipv6"], "timeout_seconds": 15.0,
  "verdict": {"strategy": "worst", "weights": {}},
  "providers": [
    {"name": "local_intel", "params": {}, "optional": false},
    {"name": "abuseipdb", "params": {"max_age_days": 90}, "optional": false}
  ]
}
```

Every declared source is listed, whether or not its credentials are configured: a source without credentials is disabled at runtime, and the result says so. `GET` runs nothing and asks no source. The task file name (`tasks/enrich-ip.yaml`) is not part of the answer. A name that is not a loaded task is a 404.

## The eight tasks

The **Sources** column lists the providers in each task file, in the order they are asked. `local_intel` is the local intel store (TAXII, MISP feeds and imports); `attack` is the ATT&CK knowledge base. Defaults per source, including the TLP of its results, are in [providers.md](providers.md).

| Task | Accepts | Sources | Kind |
|---|---|---|---|
| `ip` | ipv4, ipv6 | local_intel, abuseipdb (`max_age_days` 90), ipinfo, shodan, abusech_threatfox, abusech_urlhaus, otx, misp | lookup |
| `domain` | domain | local_intel, abusech_urlhaus, abusech_threatfox, virustotal, urlscan, otx, misp | lookup |
| `url` | url | local_intel, abusech_urlhaus, abusech_threatfox, virustotal, urlscan, otx, misp | lookup |
| `hash` | md5, sha1, sha256, sha512 | local_intel, virustotal, abusech_malwarebazaar, abusech_yaraify, abusech_threatfox, otx, misp | lookup |
| `cve` | cve | nvd, cisa_kev, vulncheck, epss, otx, misp, local_intel | lookup |
| `c99` | domain, ipv4, ipv6, url, phone | c99_subdomains, c99_whois, c99_host2ip, c99_ip2domains, c99_ip_reputation, c99_tor, c99_waf, c99_phone (filtered by indicator type; one credit per call) | lookup |
| `attack` | attack, text | attack | lookup |
| `misp` | ipv4, ipv6, domain, url, md5, sha1, sha256, sha512, email, cve, asn, btc | misp | lookup |

The task files are `tasks/enrich-ip.yaml`, `enrich-domain.yaml`, `enrich-url.yaml`, `enrich-hash.yaml`, `enrich-cve.yaml`, `attack.yaml` and `misp.yaml`. Each one declares its IoC types, its providers, its verdict strategy (`worst` by default) and its timeout (`RAVN_TASK_TIMEOUT_SECONDS` overall, `RAVN_PROVIDER_TIMEOUT_SECONDS` per provider).

**No submit task ships.** `url-scan`, `email`, `btc`, `ransomware` and `news` do not exist: their providers are not in the registry. Every task is a lookup, so nothing is sent to a source.

## The `tlp` field

Every task request takes an optional `tlp` field. It labels **your question**, not the answer.

- **CLEAR or GREEN** (the default comes from `RAVN_DEFAULT_QUERY_TLP`, which defaults to `green`): every configured source may be asked.
- **AMBER, AMBER+STRICT or RED:**
  - Ravn only uses lookup sources that do not publish what they are asked.
  - `submit` tasks are refused.

  Use this for indicators from an ongoing investigation that must not reach the adversary.

**Results carry TLP too.** Each source's results have a TLP label ([providers.md](providers.md)), and every result is returned, TLP:RED included ([ADR-0006](adr/0006-open-access.md)). `TaskResult.tlp` is the most restrictive label among the findings with data, so you can see at a glance how far you may share the result. [architecture.md §9](architecture.md#9-traffic-light-protocol-tlp) explains TLP in full.

## Extract

```text
POST /v1/extract           {"text": "…", "tlp": "green"}
```

Finds every IoC in the text (up to `RAVN_EXTRACT_MAX_IOCS`, default 20), runs the matching task for each one and returns:

- `results`: one `TaskResult` per IoC
- `skipped`: how many IoCs were dropped because of the `RAVN_EXTRACT_MAX_IOCS` cap
- `unsupported`: the values no lookup task accepts

## Export

```text
GET /v1/results/{id}/stix
GET /v1/results/{id}/misp
```

Returns the stored result with that ID as a STIX 2.1 bundle or a MISP event. Results are kept for `RAVN_RESULT_RETENTION` (default 24 h). There is no "latest result" route: the ID from the `TaskResult` is the only handle. An unknown ID or format is a 404.

## Example

The address below is a documentation example (RFC 5737). Real private and reserved addresses are rejected.

```text
POST /v1/tasks/ip  {"value": "203.0.113[.]42", "tlp": "amber"}
→ 200  id 019a…, task ip, verdict malicious, tlp amber
       abuseipdb        malicious, score 100, 1254 reports
       ipinfo           AS64500 ExampleNet, NL
       shodan           ports 22, 80, 8080, 2 known vulnerabilities
       abusech_threatfox botnet_cc, Mirai
       otx              seen in 3 pulses
       local_intel      seen in feed partner-taxii (TLP:AMBER)
```

- The IoC is accepted in defanged form and normalised.
- Each finding keeps its source's TLP; the assembled result is labelled with the most restrictive one.
- Labels written by Ravn are English. Values returned by a source are returned as received.
