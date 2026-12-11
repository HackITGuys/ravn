# Ravn: project description

- **Status:** current scope as of 2026-12-11. Decisions: [ADR-0007](adr/0007-api-first-scope.md), the API is the product; [ADR-0008](adr/0008-remove-chat-interfaces.md), the chat interfaces, the CLI, MCP and i18n are deleted and the provider set is pruned.
- **How to read this document:** it describes what Ravn does today. In §4, "In code" means the adapter exists and runs in the current tree; "No" means it is wanted and not built. This document is the authority on scope; where it and an older document disagree, this one wins.

## 1. What Ravn is

Ravn is an HTTP API for indicator enrichment. A caller sends one indicator — an IP address, domain, URL, file hash, CVE ID, Microsoft KB number or phone number — and gets back one combined JSON answer: what each configured intelligence service knows about it, a verdict, and the Traffic Light Protocol (TLP) label that says how far the answer may be shared.

The API is the only surface. There is one process, one endpoint set and one entrypoint (`ravn`, or `ravn --check` to validate configuration), and everything else that used to exist to present an answer — the chat bot, the CLI, the MCP stub, the translation catalogs — has been deleted (§2).

**Who it is for:** HackITGuys analysts, scripts and SOAR playbooks, and AI assistants that need one answer instead of ten browser tabs. They need it to be predictable (stable schema, documented error behaviour) and safe (no indicator leaves Ravn for a service that is not configured to receive it).

**Lineage:** Ravn is the same codebase as v0.1, which shipped as a Discord bot with a REST API attached. What changes is the direction of the product, not the engine.

## 2. Scope

**In scope now**

1. One FastAPI application serving `/v1`, with OpenAPI at `/openapi.json`.
2. Task-based endpoints: one task per indicator type, defined in YAML, combining the sources in §4.
3. Bulk extraction: pull every indicator out of a block of text and enrich each one.
4. Parallel fan-out with a timeout per source; a failing source degrades the answer, never the request.
5. Caching, per-source rate limiting, a circuit breaker, and partial-result reporting.
6. One normalised response schema: findings per source, verdict, TLP, and links back to the vendor's own UI.
7. Machine-readable output only: no rendering, no chat formatting, and vendor data is never translated.

**Removed (ADR-0008)**

- The Discord bot, the CLI, the text renderers, the MCP stub and the gettext catalogs, with their dependencies (`discord.py`, `click`, `babel`) and their settings. Nothing is paused: a removed interface has no code path and no configuration key.
- Chat adapters beyond Discord (Slack, Mattermost, Teams) were never built and are no longer planned.
- The providers that were not on the agreed list: GreyNoise, RDAP, crt.sh, CIRCL hashlookup, and the Tor exit and cloud provider range datasets.

**Kept deliberately**

- The intel store, STIX 2.1 import and export, TAXII 2.1 polling, MISP over REST and `config/feeds.yaml`. They are how a lookup answers from what the team already knows, and how ATT&CK reaches the `attack` task. Feed ingest is maintained but not being extended.

**Non-goals**

- No LLM at runtime. The API is deterministic.
- Ravn never fetches a caller-supplied URL itself. A provider may only call its own allow-listed base URLs (NFR-SEC-02).
- Not a scanner. No port scanning, no active probing, no submissions to third parties unless an explicit submit task says so.
- No access control beyond one bearer token ([ADR-0006](adr/0006-open-access.md)). No per-user quotas, no TLP ceiling on output.

## 3. How one request is answered

```
client
  → POST /v1/tasks/{task}   (bearer token)
  → engine                 picks the task file, validates the indicator, refangs it
  → providers in parallel  each: cache → rate limiter → SDK or httpx → Finding
  → verdict + TLP          worst-case roll-up over the findings that have data
  → TaskResult JSON        every finding, plus a reason for each source that failed
```

The pieces that make that predictable:

| Concern | Behaviour |
|---|---|
| Task definitions | YAML in `tasks/`. A task names its providers and the indicator types it accepts. Adding a task that combines existing sources needs no Python |
| Failure isolation | A source that returns 401/403, 404, 429, 5xx, a timeout or malformed JSON becomes a `Finding` carrying its error. The request still answers 200 |
| Caching | Each provider declares a TTL (15 min–24 h depending on how fast the source's data changes). Cache keys never contain a caller identity |
| Rate limits | One limiter per provider, set to the vendor's documented quota. `Retry-After` is honoured on 429. Five consecutive failures open a circuit for 60 s |
| Credentials | A provider without its credential is disabled, never called, and reported as "not configured: set RAVN_<NAME>" rather than as an error. Sources that answer without a key (urlscan search, NVD, EPSS, CISA KEV, the local store) stay on at a lower quota |
| Clients | The vendor's own SDK where one is official and cheap to import (VirusTotal, ipinfo, Shodan, OTX), a thin `httpx` client everywhere else. Both sit behind the same provider interface ([ADR-0003](adr/0003-sdk-policy.md)) |
| Untrusted data | Everything a source returns is treated as untrusted: escaped, length-limited, and never used to build a URL Ravn fetches |
| OPSEC | The query TLP (default GREEN, `RAVN_DEFAULT_QUERY_TLP`) suppresses submit tasks and skips sources that would publish what they are asked |

## 4. Services

Thirteen vendors, twenty-five API surfaces. "In code" means the adapter exists in `src/ravn/providers/` today; a credential for a row marked *No* is read and then ignored, because no provider consumes it yet. A provider whose credential is absent is disabled rather than failing, unless it declares a free tier ([configuration.md](configuration.md#credentials)).

### Reputation and network context

| Service | What Ravn asks it | Endpoint base | Public API documentation | Credential | In code |
|---|---|---|---|---|---|
| VirusTotal | File, URL, domain and IP reports | `https://www.virustotal.com/api/v3/` | [docs.virustotal.com/reference/overview](https://docs.virustotal.com/reference/overview) | `RAVN_VIRUSTOTAL_API_KEY` | Yes |
| AbuseIPDB | Abuse confidence score and report history for an IP | `https://api.abuseipdb.com/api/v2/` | [docs.abuseipdb.com](https://docs.abuseipdb.com/) | `RAVN_ABUSEIPDB_API_KEY` | Yes |
| Criminal IP | IP and domain risk score, open ports, vulnerabilities | `https://api.criminalip.io/v1/` | [criminalip.io/developer/api](https://www.criminalip.io/developer/api) | `RAVN_CRIMINALIP_API_KEY` | No |
| IPinfo | Geolocation, ASN, organisation; privacy flags on the paid tier | `https://api.ipinfo.io/lite/` | [ipinfo.io/developers/lite-api](https://ipinfo.io/developers/lite-api) · [max-api](https://ipinfo.io/developers/max-api) | `RAVN_IPINFO_TOKEN` | Yes (lite) |
| Shodan | Open ports, banners, known vulnerabilities | `https://api.shodan.io/` | [developer.shodan.io/api](https://developer.shodan.io/api) | `RAVN_SHODAN_API_KEY` | Yes |
| AlienVault OTX | Pulses and related indicators | `https://otx.alienvault.com/api/v1/` | [otx.alienvault.com/api](https://otx.alienvault.com/api) | `RAVN_OTX_API_KEY` | Yes |

### URLs and web content

| Service | What Ravn asks it | Endpoint base | Public API documentation | Credential | In code |
|---|---|---|---|---|---|
| urlscan.io | Existing scans and results for a URL, domain or IP | `https://urlscan.io/api/v1/` | [docs.urlscan.io/apis/urlscan-openapi](https://docs.urlscan.io/apis/urlscan-openapi/) | `RAVN_URLSCAN_API_KEY` (search works without) | Yes (search) |

### Files and malware

| Service | What Ravn asks it | Endpoint base | Public API documentation | Credential | In code |
|---|---|---|---|---|---|
| abuse.ch MalwareBazaar | Sample metadata and signatures by hash | `https://mb-api.abuse.ch/api/v1/` | [bazaar.abuse.ch/api](https://bazaar.abuse.ch/api/) | `RAVN_ABUSECH_AUTH_KEY` | Yes |
| abuse.ch ThreatFox | IOCs, malware family, submit an IOC | `https://threatfox-api.abuse.ch/api/v1/` | [threatfox.abuse.ch/api](https://threatfox.abuse.ch/api/) | `RAVN_ABUSECH_AUTH_KEY` | Yes |
| abuse.ch URLhaus | Malware distribution URLs and hosts | `https://urlhaus-api.abuse.ch/v2/` | [urlhaus.abuse.ch/api](https://urlhaus.abuse.ch/api/) | `RAVN_ABUSECH_AUTH_KEY` | Yes |
| abuse.ch YARAify | YARA and ClamAV matches for a hash | `https://yaraify-api.abuse.ch/api/v1/` | [yaraify.abuse.ch/api](https://yaraify.abuse.ch/api/) | `RAVN_ABUSECH_AUTH_KEY` | Yes |
| abuse.ch Hunting | False-positive list, collections across all abuse.ch platforms | `https://hunting-api.abuse.ch/api/v1/` | [hunting.abuse.ch/api](https://hunting.abuse.ch/api/) | `RAVN_ABUSECH_AUTH_KEY` | No |

One abuse.ch Auth-Key covers all five endpoints. It is free, sent as the `Auth-Key` header on every request, and issued at [auth.abuse.ch](https://auth.abuse.ch/).

### c99.nl

One key (`RAVN_C99_API_KEY`), passed as the `key` query parameter. **Every call spends a credit**, so these eight APIs are their own `c99` task instead of being added to `ip`, `domain` and `url`: a routine lookup does not quietly cost money. Each provider answers only the indicator types it supports, so the task returns three rows for a domain, four for an IP, one for a URL and one for a phone number.

| Service | What Ravn asks it | Endpoint | Public API documentation | Credential | In code |
|---|---|---|---|---|---|
| c99 Subdomain Finder and CloudFlare Resolver | Subdomains of a domain; also resolves CloudFlare | `https://api.c99.nl/subdomainfinder` | [api.c99.nl](https://api.c99.nl/) | `RAVN_C99_API_KEY` | Yes |
| c99 IP Reputation/Malicious IP Checker | Is the address on known malicious-IP lists? | `https://api.c99.nl/ipreputation` | [api.c99.nl](https://api.c99.nl/) | `RAVN_C99_API_KEY` | Yes |
| c99 Phone Lookup | Validity, country and carrier for a number | `https://api.c99.nl/phonelookup` | [api.c99.nl](https://api.c99.nl/) | `RAVN_C99_API_KEY` | Yes |
| c99 Firewall Technology (WAF) Detector | Which WAF fronts the site | `https://api.c99.nl/firewalldetector` | [api.c99.nl](https://api.c99.nl/) | `RAVN_C99_API_KEY` | Yes |
| c99 Host to IP | The server address behind a hostname | `https://api.c99.nl/host2ip` | [api.c99.nl](https://api.c99.nl/) | `RAVN_C99_API_KEY` | Yes |
| c99 IP 2 Domains | Domains hosted on an address (reverse IP) | `https://api.c99.nl/ip2domains` | [api.c99.nl](https://api.c99.nl/) | `RAVN_C99_API_KEY` | Yes |
| c99 Whois Checker | Registration data for a domain | `https://api.c99.nl/whois` | [api.c99.nl](https://api.c99.nl/) | `RAVN_C99_API_KEY` | Yes |
| c99 TOR Checker | Is the address a Tor exit node? | `https://api.c99.nl/torchecker` | [api.c99.nl](https://api.c99.nl/) | `RAVN_C99_API_KEY` | Yes |

Endpoint names and query parameters are verified against the live service; the *response shapes* are not, because that needs a key. The provider parses JSON where the endpoint returns it and falls back to `Key: value` facts or line lists, which is deliberately tolerant. See `src/ravn/providers/c99.py`.

### Vulnerabilities and Microsoft

| Service | What Ravn asks it | Endpoint base | Public API documentation | Credential | In code |
|---|---|---|---|---|---|
| NVD | CVE description, CVSS, CWE, CPE, references | `https://services.nvd.nist.gov/rest/json/cves/2.0` | [nvd.nist.gov/developers/vulnerabilities](https://nvd.nist.gov/developers/vulnerabilities) | `RAVN_NVD_API_KEY` (optional, raises the quota) | Yes |
| VulnCheck | Enriched CVE data and VulnCheck KEV | `https://api.vulncheck.com/v3/` | [docs.vulncheck.com/api/v3](https://docs.vulncheck.com/api/v3) | `RAVN_VULNCHECK_API_KEY` | Yes |
| Microsoft Security Update Guide (MSRC) | Microsoft CVE detail, affected products, KB articles | `https://api.msrc.microsoft.com/sug/v2.0/en-US/` | [MSRC-Microsoft-Security-Updates-API](https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API) · [$metadata](https://api.msrc.microsoft.com/sug/v2.0/en-US/$metadata) | None | No |
| Microsoft CVRF | Monthly release documents that bundle a month of CVEs and KBs | `https://api.msrc.microsoft.com/cvrf/v3.0/` | same repository, `docs/` (OpenAPI definition for CVRF) | None | No |

### Personal data

| Service | What Ravn asks it | Endpoint base | Public API documentation | Credential | In code |
|---|---|---|---|---|---|
| Have I Been Pwned | Breaches that exposed an email address or domain | `https://haveibeenpwned.com/api/v3/` | [haveibeenpwned.com/API/v3](https://haveibeenpwned.com/API/v3) | `RAVN_HIBP_API_KEY` (paid) | No |

### Already wired, not on the requested list

Still contributing to the `cve` task: FIRST EPSS and CISA KEV, which supply exploitation context. Still contributing everywhere: MISP, the local intel store and MITRE ATT&CK. GreyNoise, RDAP, crt.sh, CIRCL hashlookup and the Tor/cloud datasets were removed by [ADR-0008](adr/0008-remove-chat-interfaces.md); the reasons are in the removed-sources table in [providers.md](providers.md).

## 5. Microsoft CVE and KB lookups

Both come from Microsoft's MSRC APIs: the Security Update Guide (SUG) API for CVE and KB detail, and the CVRF API for whole monthly releases. SUG is OData, neither needs a credential, and SUG answers both questions directly. Verified against the live services on 2026-12-11.

**A Microsoft CVE**

```
GET https://api.msrc.microsoft.com/sug/v2.0/en-US/vulnerability
      ?$filter=cveNumber eq 'CVE-2024-21412'
```

Returns one record: `cveTitle`, `severity`, `impact`, `baseScore`, `temporalScore`, `vectorString`, `exploited`, `publiclyDisclosed`, `cweList`, `releaseNumber`, `mitreUrl`, and Microsoft's own FAQ articles.

**Affected products, fixed builds and KB numbers for that CVE**

```
GET https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct
      ?$filter=cveNumber eq 'CVE-2024-21412'
```

Returns one record per product and architecture (20 for this CVE). Each carries `product`, `productFamily`, `architecture`, `cpe`, `baseProductVersion`, `fixedBuildNumber` and `kbArticles[]` with:

| Field | Meaning |
|---|---|
| `articleName` | The KB number, e.g. `5034768` |
| `articleUrl` | `https://support.microsoft.com/help/5034768` |
| `downloadUrl` | A Microsoft Update Catalog search for that KB |
| `supercedence` | The KB this one replaces |
| `rebootRequired` | Whether installing it needs a reboot |

**Everything one KB number fixes**

```
GET https://api.msrc.microsoft.com/sug/v2.0/en-US/affectedProduct
      ?$filter=kbArticles/any(o: o/articleName eq '5034768')
```

Returns one record per affected product and CVE (191 for KB5034768), which is the patch's full CVE list.

**Monthly release documents**

```
GET https://api.msrc.microsoft.com/cvrf/v3.0/updates
GET https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/2024-Feb
```

The list gives IDs such as `2024-Feb` and each one's `CvrfUrl`. Use this when you need the whole month rather than a single CVE.

**Things that will bite**

- **No credential, but no quota either.** Microsoft does not document a rate limit for SUG. Cache hard (a published release never changes) and identify Ravn with a `User-Agent`.
- **A non-Microsoft CVE returns HTTP 200 with `@odata.count: 0`.** That is a normal answer meaning "no Microsoft advisory", not an error. Microsoft does track a few third-party CVEs it ships (Log4j, for example), so 0 is informative.
- **No published OpenAPI document for SUG.** `$metadata` is the only machine-readable contract; the repository's OpenAPI definition covers the CVRF API. Parse defensively and pin the version path (`v2.0`).
- **CVRF v3 is XML and coarse.** Monthly documents are still served (verified for `2026-Nov`), but they carry the whole release; use SUG for per-CVE detail.
- **The Update Catalog has no public API.** Link out to `downloadUrl`; do not scrape it.

## 6. Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/tasks` | The task catalogue: name, kind, description, accepted indicator types |
| GET | `/v1/tasks/{task}` | One task's definition: kind, accepted indicator types, timeout, verdict strategy and its sources with their parameters |
| GET | `/providers` | The provider inventory: state, reason, indicator types, TLP, rate limits, daily quota left, circuit breaker and last call (bearer token) |
| GET | `/health` | Program status and a lean reachability summary per provider endpoint (last check, status, round trip). No provider configuration |
| POST | `/v1/tasks/{task}` | Run one task on one indicator |
| POST | `/v1/extract` | Pull every indicator out of a text block and enrich each |
| GET | `/v1/results/{id}/{fmt}` | Export a stored result as `stix` or `misp` |
| GET | `/healthz`, `/readyz` | Liveness; readiness also checks the database |
| GET | `/metrics` | Prometheus, when `RAVN_METRICS_ENABLED=true` |
| GET | `/openapi.json` | The schema, generated from the FastAPI app |

There are eight tasks, and this is exactly which tools each one asks:

| Task | Accepts | Sources (in task order) |
|---|---|---|
| `ip` | ipv4, ipv6 | `local_intel`, AbuseIPDB, IPinfo, Shodan, ThreatFox, URLhaus, OTX, MISP |
| `domain` | domain | `local_intel`, URLhaus, ThreatFox, VirusTotal, urlscan.io, OTX, MISP |
| `url` | url | `local_intel`, URLhaus, ThreatFox, VirusTotal, urlscan.io, OTX, MISP |
| `hash` | md5, sha1, sha256, sha512 | `local_intel`, VirusTotal, MalwareBazaar, YARAify, ThreatFox, OTX, MISP |
| `cve` | cve | NVD, CISA KEV, VulnCheck, EPSS, OTX, MISP, `local_intel` |
| `c99` | domain, ipv4, ipv6, url, phone | the eight c99.nl APIs above, filtered by indicator type |
| `attack` | attack, text | ATT&CK knowledge base |
| `misp` | ipv4, ipv6, domain, url, hashes, email, cve, asn, btc | MISP |

The task files are in `tasks/`. Changing which tools a task asks, or adding a task that combines existing ones, is a YAML edit; the API and the engine stay as they are.

```sh
curl -s https://ravn.example.internal/v1/tasks/ip \
  -H "Authorization: Bearer $RAVN_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"value": "8.8.8.8"}'
```

```json
{
  "id": "0f6c1f8e2b7a4d51",
  "task": "ip",
  "ioc": {"type": "ipv4", "value": "8.8.8.8", "original": "8.8.8.8"},
  "verdict": "harmless",
  "tlp": "CLEAR",
  "findings": [
    {
      "provider": "abuseipdb",
      "provider_name": "AbuseIPDB",
      "status": "ok",
      "verdict": "harmless",
      "score": 0,
      "facts": [{"label": "Abuse reports", "value": "0 in the last 90 days"}],
      "tags": [],
      "links": ["https://www.abuseipdb.com/check/8.8.8.8"],
      "tlp": "CLEAR",
      "cached": false,
      "fetched_at": "2026-12-11T18:05:43Z"
    },
    {
      "provider": "shodan",
      "provider_name": "Shodan",
      "status": "error",
      "verdict": "unknown",
      "facts": [],
      "tags": [],
      "links": [],
      "tlp": "CLEAR",
      "error": "429 rate limited, retry after 30 s",
      "cached": false,
      "fetched_at": "2026-12-11T18:05:44Z"
    }
  ],
  "started_at": "2026-12-11T18:05:43Z",
  "finished_at": "2026-12-11T18:05:45Z"
}
```

`status` is one of `ok`, `not_found`, `error`, `timeout` or `skipped`. `raw` (the trimmed vendor payload) is present in the model but omitted above for brevity. `request` carries only `task` and `query_tlp`: there is no caller context to record ([ADR-0008](adr/0008-remove-chat-interfaces.md)).

Errors are HTTP-significant and shallow: `401` for a missing or wrong token, `403` when the query TLP forbids the task, `404` for an unknown task or result, `422` for an indicator that fails validation. Everything a source does wrong ends up inside `findings`, never as a 5xx.

## 7. Configuration

All settings are `RAVN_*` environment variables, each also readable from a Docker secret file in `/run/secrets/`. The full reference is [configuration.md](configuration.md).

| Setting | Purpose |
|---|---|
| `RAVN_API_TOKEN` | Bearer token for every `/v1` call. Without it, the API refuses everything |
| `RAVN_<PROVIDER>_API_KEY` / `_TOKEN` | Per-source credential. A source without one is disabled |
| `RAVN_ABUSECH_AUTH_KEY` | One key for all five abuse.ch endpoints |
| `RAVN_C99_API_KEY` | The c99.nl key. Credit-metered: one credit per call |
| `RAVN_PROVIDERS_DISABLED` | Comma-separated providers to switch off |
| `RAVN_DEFAULT_QUERY_TLP` | OPSEC label for queries that do not set one (default `GREEN`) |
| `RAVN_PROVIDER_TIMEOUT_SECONDS` | Per-source timeout (default 10) |
| `RAVN_TASK_TIMEOUT_SECONDS` | Overall task timeout (default 15) |
| `RAVN_CIRCUIT_FAILURES`, `RAVN_CIRCUIT_COOLDOWN_SECONDS` | Circuit breaker thresholds |
| `RAVN_LOG_LEVEL`, `RAVN_LOG_FILE`, `RAVN_LOG_STDOUT_FORMAT` | RFC 5424 levels; JSONL file; `text` or `json` |
| `RAVN_METRICS_ENABLED` | Expose `/metrics` |

Microsoft needs no configuration: no key, so a new `microsoft` provider is enabled as soon as it exists.

The settings that belonged to the removed interfaces (`RAVN_DISCORD_*`, `RAVN_MCP_ENABLED`, `RAVN_DEFAULT_LOCALE`, `RAVN_JOB_MAX_WAIT_SECONDS`, `RAVN_GREYNOISE_API_KEY`) no longer exist. An older deployment that still sets them starts normally: unknown `RAVN_*` variables are ignored.

## 8. What has to be built

| Item | Work |
|---|---|
| Have I Been Pwned provider | New adapter. Paid key; results are personal data, so TLP AMBER by default and off unless `RAVN_HIBP_API_KEY` is set |
| Criminal IP provider | New adapter. The API has per-plan endpoint access, so degrade gracefully when an endpoint returns a plan error instead of a data error |
| Microsoft MSRC provider | New adapter covering §5: CVE detail, affected products and KBs, and KB-number lookup. Shares the `cve` task with NVD, VulnCheck, CISA KEV and EPSS |
| `kb` task | New task file with `accepts: [kb]`, which also needs a new `kb` indicator type in `core/ioc.py`. That makes a KB number a first-class indicator alongside a CVE |
| Verdict rules for Microsoft | `exploited: "Yes"` should raise the verdict to "Exploited in the wild" the same way CISA KEV does |

Order: Microsoft first (no credential, highest value against the existing `cve` task), then HIBP, then Criminal IP.

## 9. Open questions

1. **Per-source endpoints?** `GET /v1/virustotal/{indicator}` would be simpler for scripts that want one vendor, but it doubles the API surface and bypasses the combined verdict. The task endpoints are the current design.
2. **HIBP by default?** It answers questions about people. Opt-in behind its own credential, or available whenever the key is present?
3. **Daily credit budgets.** Shodan, Criminal IP, VirusTotal and now the eight c99.nl APIs are metered; c99 charges per call. Should Ravn enforce a daily cap per provider, or leave that to the account holder?
4. **Result retention.** Stored results expire after `RAVN_RESULT_RETENTION` (24 h). Does the API need to keep them longer for exports?

## 10. Related documents

| Document | Contents |
|---|---|
| [requirements.md](requirements.md) | Numbered requirements with IDs (FR-…, NFR-…). Still valid except where ADR-0007 pauses an interface |
| [architecture.md](architecture.md) | Components, data model, TLP, security model, logging |
| [providers.md](providers.md) | Every source in detail: capabilities, auth, cost, rate limits, TLP |
| [configuration.md](configuration.md) | Environment variables, secrets, `feeds.yaml`, task files |
| [adr/0007](adr/0007-api-first-scope.md) | The decision that made the API the product |
| [adr/0008](adr/0008-remove-chat-interfaces.md) | The decision that deleted the chat interfaces, CLI, MCP and i18n, and pruned the providers |
