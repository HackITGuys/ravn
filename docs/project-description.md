# Ravn: project description

> **Note (ADR-0022, 2026-12-16):** the provider/feed/subscriber scope described below was
> removed. Ravn is now the API core (lookups, tasks, signed callbacks, token management); bot
> applications own sources, feeds and alerting ([docs/bots.md](bots.md)). Being rewritten —
> see TODO.md.

- **Status:** current scope as of 2026-12-16. Decisions: [ADR-0007](adr/0007-api-first-scope.md), the API is the product; [ADR-0008](adr/0008-remove-chat-interfaces.md), the chat interfaces, the CLI and i18n are deleted; [ADR-0012](adr/0012-mcp-streamable-http.md), MCP is a second adapter over the same engine; [ADR-0022](adr/0022-remove-providers-feeds-subscribers.md), providers, feeds and subscribers are removed — bots own them via signed per-call callbacks; [ADR-0023](adr/0023-api-token-management.md), API tokens are managed through the API with a managed admin secret.
- **How to read this document:** it describes what Ravn does today. In §4, "In code" means the adapter exists and runs in the current tree; "No" means it is wanted and not built. This document is the authority on scope; where it and an older document disagree, this one wins.

## 1. What Ravn is

Ravn is an HTTP API for indicator enrichment. A caller sends one indicator — an IP address, a CIDR block or range, a domain, a URL, a file hash, a CVE ID or a Microsoft KB number — and gets back one combined JSON answer: what each configured intelligence service knows about it, a verdict, and the Traffic Light Protocol (TLP) label that says how far the answer may be shared. A caller with a block of text sends it to an asynchronous task instead and polls for the answer.

There is one process and one entrypoint (`ravn`, or `ravn --check` to validate configuration). Programs call the REST API; assistants call the MCP endpoint at `/mcp` on the same app, which answers the same questions with the same engine (ADR-0012). Everything else that used to exist to present an answer — the chat bot, the CLI, the translation catalogues — has been deleted (§2).

**Who it is for:** HackITGuys analysts, scripts and SOAR playbooks, and AI assistants that need one answer instead of ten browser tabs. They need it to be predictable (stable schema, documented error behaviour) and safe (no indicator leaves Ravn for a service that is not configured to receive it).

**Lineage:** Ravn is the same codebase as v0.1, which shipped as a Discord bot with a REST API attached. What changes is the direction of the product, not the engine.

## 2. Scope

**In scope now**

1. One FastAPI application serving `/v1`, with OpenAPI at `/openapi.json`.
2. Lookup endpoints: one lookup function per indicator type, defined in YAML, combining the sources in §4. A scan is a second function with the same name, which runs that lookup first and only then submits the indicator for a new scan.
3. Asynchronous tasks: a block of text becomes one background task with a UUIDv4, a document to poll and an append-only event log, and can be published to configured subscribers. A scan is a task too, so a caller that started one waits on the same list and the same event log.
4. Parallel fan-out with a timeout per source; a failing source degrades the answer, never the request.
5. Caching, per-source rate limiting, a circuit breaker, and partial-result reporting.
6. One normalised response schema: findings per source, verdict, TLP, and links back to the vendor's own UI.
7. Machine-readable output only: no rendering, no chat formatting, and vendor data is never translated.
8. MCP over Streamable HTTP at `/mcp`, behind the same token, with one tool per lookup function. A tool call runs the engine and returns the standard IOC response — the same shape as the REST lookup and the stored-result retrieval; scans and tasks are not tools (ADR-0012, ADR-0013).

**Removed (ADR-0008)**

- The Discord bot, the CLI, the text renderers, the MCP stub and the gettext catalogues, with their dependencies (`discord.py`, `click`, `babel`) and their settings. (No MCP code existed; the adapter in scope item 8 is new, ADR-0012.) Nothing is paused: a removed interface has no code path and no configuration key.
- Chat adapters beyond Discord (Slack, Mattermost, Teams) were never built and are no longer planned.
- The providers that were not on the agreed list: GreyNoise, RDAP, crt.sh, CIRCL hashlookup, and the Tor exit and cloud provider range datasets.

**Kept deliberately**

- The intel store, STIX 2.1 import and export, TAXII 2.1 polling, MISP over REST and `config/feeds.yaml`. They are how a lookup answers from what the team already knows, and how ATT&CK is kept in the store. Feed ingest is maintained but not being extended.

**Non-goals**

- No LLM at runtime. The API is deterministic.
- Ravn never fetches a caller-supplied URL itself. A provider may only call its own allow-listed base URLs (NFR-SEC-02).
- Not a scanner. No port scanning, no active probing, no submissions to third parties unless a scan function says so. One scan ships: `POST /v1/scan/url`, which publishes the URL to urlscan.io and VirusTotal.
- No access control beyond one bearer token ([ADR-0006](adr/0006-open-access.md)). No per-user quotas, no TLP ceiling on output.

## 3. How one request is answered

```
client
  → POST /v1/lookup/{function}   (bearer token; /v1/scan/{function} for a scan)
  → engine                       picks the function, validates the indicator, refangs it
  → providers in parallel        each: cache → rate limiter → SDK or httpx → Finding
  → verdict + TLP                worst-case roll-up over the findings that have data
  → LookupResult envelope        {lookup, kind, targets, results[]}: every finding, plus a
                                 reason for each source that failed
```

A task is the same flow repeated in the background. `POST /v1/tasks` plans one lookup per indicator it can recognise, answers `202` with the task id, and appends every step to the task's event log.

The pieces that make that predictable:

| Concern | Behaviour |
|---|---|
| Lookup definitions | YAML in `lookups/`. A function names its providers and the indicator types it accepts. Adding a function that combines existing sources needs no Python |
| Failure isolation | A source that returns 401/403, 404, 429, 5xx, a timeout or malformed JSON becomes a `Finding` carrying its error. The request still answers 200 |
| Caching | Each provider declares a TTL (15 min–7 d depending on how fast the source's data changes), cached in SQLite. Whole replies are cached persistently in Redis when `RAVN_REDIS_URL` is set: one indicator (e.g. one MD5 hash) maps to its cached set of scans for 72 h, failed lookups for 5 m, and hashes seen in a reply are indexed to it. Cache keys never contain a caller identity |
| Rate limits | One limiter per provider, set to the vendor's documented quota. `Retry-After` is honoured on 429. Five consecutive failures open a circuit for 60 s |
| Credentials | A provider without its credential is disabled, never called, and reported as "not configured: set RAVN_<NAME>" rather than as an error. Sources that answer without a key (urlscan search, NVD, EPSS, CISA KEV, the local store) stay on at a lower quota |
| Clients | The vendor's own SDK where one is official and cheap to import (VirusTotal, ipinfo, Shodan, OTX), a thin `httpx` client everywhere else. Both sit behind the same provider interface ([ADR-0003](adr/0003-sdk-policy.md)) |
| Untrusted data | Everything a source returns is treated as untrusted: escaped, length-limited, and never used to build a URL Ravn fetches |
| OPSEC | The query TLP (default GREEN, `RAVN_DEFAULT_QUERY_TLP`) refuses a scan at AMBER or higher and skips sources that would publish what they are asked |

## 4. Services

Fourteen vendors; a vendor may offer more than one API surface. "In code" means the adapter exists in `src/ravn/providers/` today; a credential for a row marked *No* is read and then ignored, because no provider consumes it yet. A provider whose credential is absent is disabled rather than failing, unless it declares a free tier ([configuration.md](configuration.md#credentials)).

### Reputation and network context

| Service | What Ravn asks it | Endpoint base | Public API documentation | Credential | In code |
|---|---|---|---|---|---|
| VirusTotal | File, URL, domain and IP reports; submitting a URL, and a file when `RAVN_VIRUSTOTAL_ALLOW_UPLOAD=true` | `https://www.virustotal.com/api/v3/` | [docs.virustotal.com/reference/overview](https://docs.virustotal.com/reference/overview) | `RAVN_VIRUSTOTAL_API_KEY` | Yes (lookup and submit) |
| AbuseIPDB | Abuse confidence score and report history for an IP | `https://api.abuseipdb.com/api/v2/` | [docs.abuseipdb.com](https://docs.abuseipdb.com/) | `RAVN_ABUSEIPDB_API_KEY` | Yes |
| Criminal IP | IP and domain risk score, open ports, vulnerabilities | `https://api.criminalip.io/v1/` | [criminalip.io/developer/api](https://www.criminalip.io/developer/api) | `RAVN_CRIMINALIP_API_KEY` | No |
| IPinfo | Geolocation, ASN, organisation; privacy flags on the paid tier | `https://api.ipinfo.io/lite/` | [ipinfo.io/developers/lite-api](https://ipinfo.io/developers/lite-api) · [max-api](https://ipinfo.io/developers/max-api) | `RAVN_IPINFO_TOKEN` | Yes (lite) |
| Shodan | Open ports, banners, known vulnerabilities | `https://api.shodan.io/` | [developer.shodan.io/api](https://developer.shodan.io/api) | `RAVN_SHODAN_API_KEY` | Yes |
| AlienVault OTX | Pulses and related indicators | `https://otx.alienvault.com/api/v1/` | [otx.alienvault.com/api](https://otx.alienvault.com/api) | `RAVN_OTX_API_KEY` | Yes |

### URLs and web content

| Service | What Ravn asks it | Endpoint base | Public API documentation | Credential | In code |
|---|---|---|---|---|---|
| urlscan.io | Existing scans and results for a URL, domain or IP; a new private scan of a URL when the `url` scan asks for one | `https://urlscan.io/api/v1/` | [docs.urlscan.io/apis/urlscan-openapi](https://docs.urlscan.io/apis/urlscan-openapi/) | `RAVN_URLSCAN_API_KEY` (search works without; a scan needs the key) | Yes (lookup and submit) |
| urlquery.net | The analysis report urlquery already made for a URL. Reports only: Ravn never submits here | `https://api.urlquery.net/public/v2/` | [docs.urlquery.net/docs/api/reports](https://docs.urlquery.net/docs/api/reports) | `RAVN_URLQUERY_API_KEY` | Yes (lookup) |

### Files and malware

| Service | What Ravn asks it | Endpoint base | Public API documentation | Credential | In code |
|---|---|---|---|---|---|
| abuse.ch MalwareBazaar | Sample metadata and signatures by hash | `https://mb-api.abuse.ch/api/v1/` | [bazaar.abuse.ch/api](https://bazaar.abuse.ch/api/) | `RAVN_ABUSECH_AUTH_KEY` | Yes |
| abuse.ch ThreatFox | IOCs, malware family, submit an IOC | `https://threatfox-api.abuse.ch/api/v1/` | [threatfox.abuse.ch/api](https://threatfox.abuse.ch/api/) | `RAVN_ABUSECH_AUTH_KEY` | Yes |
| abuse.ch URLhaus | Malware distribution URLs and hosts | `https://urlhaus-api.abuse.ch/v1/` | [urlhaus.abuse.ch/api](https://urlhaus.abuse.ch/api/) | `RAVN_ABUSECH_AUTH_KEY` | Yes |
| abuse.ch YARAify | YARA and ClamAV matches for a hash | `https://yaraify-api.abuse.ch/api/v1/` | [yaraify.abuse.ch/api](https://yaraify.abuse.ch/api/) | `RAVN_ABUSECH_AUTH_KEY` | Yes |
| abuse.ch Hunting | False-positive list, collections across all abuse.ch platforms | `https://hunting-api.abuse.ch/api/v1/` | [hunting.abuse.ch/api](https://hunting.abuse.ch/api/) | `RAVN_ABUSECH_AUTH_KEY` | No |

One abuse.ch Auth-Key covers all five endpoints. It is free, sent as the `Auth-Key` header on every request, and issued at [auth.abuse.ch](https://auth.abuse.ch/).

### c99.nl

One key (`RAVN_C99_API_KEY`), passed as the `key` query parameter. **Every call spends a credit.** c99 is not a function of its own: each API is a source of the `ip` or `domain` function, so an `ip` or `domain` lookup costs credits whenever the key is set, and a task spends one credit per c99 source per address it finds. Six of the eight are listed by a shipped function: `c99_subdomains`, `c99_whois` and `c99_host2ip` by `domain`, and `c99_ip_reputation`, `c99_ip2domains` and `c99_tor` by `ip`. The WAF detector (`c99_waf`, a URL source) and the phone lookup (`c99_phone`) can still be disabled with `RAVN_PROVIDERS_DISABLED`, and no shipped function lists them, so they are never called.

An operator who does not want to spend credits should switch the c99 providers off: `RAVN_PROVIDERS_DISABLED=c99_subdomains,c99_whois,c99_host2ip,c99_ip_reputation,c99_ip2domains,c99_tor,c99_waf,c99_phone`.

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

Still contributing to the `vulnerability` function: FIRST EPSS and CISA KEV, which supply exploitation context. Still contributing to every function: MISP and the local intel store. MITRE ATT&CK is a feed with `purpose: attack`, not a function: the objects are stored, and no `/v1` endpoint answers an ATT&CK ID today. GreyNoise, RDAP, crt.sh, CIRCL hashlookup and the Tor/cloud datasets were removed by [ADR-0008](adr/0008-remove-chat-interfaces.md); the reasons are in the removed-sources table in [providers.md](providers.md).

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
| GET | `/v1/lookups` | The function catalogue: name, kind, description, accepted indicator types |
| GET | `/v1/lookup/{function}` | One lookup function's definition: accepted indicator types, timeout, verdict strategy and its sources with their parameters |
| GET | `/v1/scan/{function}` | The same for a scan, which lists the sources that may submit |
| POST | `/v1/lookup/{function}` | Answer one question about one indicator |
| POST | `/v1/scan/{function}` | Start a task that answers it and then submits the indicator for a new scan when no source had a report. Answers `202` with the task's UUIDv4 |
| POST | `/v1/tasks` | Start a task over a block of text. Answers `202` with the task's UUIDv4 |
| GET | `/v1/tasks` | List tasks. `?state=open` (the default) is queued and running; `all` adds finished and failed, and a single state narrows it |
| GET | `/v1/tasks/{id}` | One task: its state, and per indicator its state, lookup and the id of the result it produced |
| GET | `/v1/tasks/{id}/events` | Replay the event log from `?after=` and wait up to `?wait=` seconds for a new event |
| GET | `/providers` | The provider inventory: state, reason, indicator types, TLP, rate limits, daily quota left, circuit breaker and last call (bearer token) |
| GET | `/health` | Program status and a lean reachability summary per provider endpoint (last check, status, round trip). No provider configuration |
| GET | `/v1/results/{id}/{fmt}` | Retrieve a stored result: `json` as the standard IOC response (ADR-0013), `stix` or `misp` as an export |
| GET | `/healthz`, `/readyz` | Liveness; readiness also checks the database |
| GET | `/metrics` | Prometheus, when `RAVN_METRICS_ENABLED=true` |
| GET | `/openapi.json` | The schema, generated from the FastAPI app |

`POST /v1/tasks/{task}`, `GET /v1/tasks/{task}` and `POST /v1/extract` are gone, with no compatibility shim ([ADR-0009](adr/0009-endpoint-families.md)): a function is a `/v1/lookup` or `/v1/scan` endpoint, and bulk work is `POST /v1/tasks`. A client that needs the current function names reads `GET /v1/lookups`.

Six functions ship today, and this is exactly which tools each one asks:

| Function | Accepts | Sources (in lookup order) |
|---|---|---|
| `ip` | ipv4, ipv6 | `local_intel`, AbuseIPDB, IPinfo, Shodan, ThreatFox, URLhaus, OTX, MISP, c99 IP Reputation, c99 IP to Domains, c99 Tor |
| `domain` | domain | `local_intel`, URLhaus, ThreatFox, VirusTotal, urlscan.io, OTX, MISP, c99 Subdomain Finder, c99 WHOIS, c99 Host to IP |
| `url` | url | `local_intel`, URLhaus, ThreatFox, VirusTotal, urlscan.io, urlquery.net, OTX, MISP |
| `hash` | md5, sha1, sha256, sha512 | `local_intel`, VirusTotal, MalwareBazaar, YARAify, ThreatFox, OTX, MISP |
| `vulnerability` | cve, kb | NVD, CISA KEV, VulnCheck, EPSS, OTX, MISP, `local_intel` |
| `url` (scan) | url | Runs the `url` lookup above, then submits to urlscan.io and VirusTotal |

The function files are in `lookups/`. Changing which tools a function asks, or adding a function that combines existing ones, is a YAML edit; the API and the engine stay as they are.

```sh
curl -s https://ravn.example.internal/v1/lookup/ip\
  -H "Authorization: Bearer $RAVN_API_TOKEN"\
  -H "Content-Type: application/json"\
  -d '{"value": "8.8.8.8"}'
```

```json
{
  "lookup": "ip",
  "kind": "lookup",
  "targets": 1,
  "results": [
    {
      "id": "019bf2c4-6a1f-7c31-9a8e-2d51b0e7c4aa",
      "ioc": {"type": "ipv4", "value": "8.8.8.8", "original": "8.8.8.8"},
      "query_tlp": "green",
      "verdict": "harmless",
      "tlp": "clear",
      "started_at": "2026-12-11T18:05:43Z",
      "finished_at": "2026-12-11T18:05:45Z"
    }
  ],
  "entries": [
    {
      "service": "abuseipdb",
      "service_name": "AbuseIPDB",
      "lookup": "ip",
      "kind": "lookup",
      "ioc": {"type": "ipv4", "value": "8.8.8.8", "original": "8.8.8.8"},
      "result_id": "019bf2c4-6a1f-7c31-9a8e-2d51b0e7c4aa",
      "status": "ok",
      "verdict": "harmless",
      "score": 0,
      "facts": [{"label": "Abuse reports", "value": "0 in the last 90 days"}],
      "tags": [],
      "links": ["https://www.abuseipdb.com/check/8.8.8.8"],
      "tlp": "clear",
      "data": {"ipAddress": "8.8.8.8", "abuseConfidenceScore": 0},
      "error": null,
      "cached": false,
      "fetched_at": "2026-12-11T18:05:43Z"
    },
    {
      "service": "shodan",
      "service_name": "Shodan",
      "lookup": "ip",
      "kind": "lookup",
      "ioc": {"type": "ipv4", "value": "8.8.8.8", "original": "8.8.8.8"},
      "result_id": "019bf2c4-6a1f-7c31-9a8e-2d51b0e7c4aa",
      "status": "error",
      "verdict": "unknown",
      "score": null,
      "facts": [],
      "tags": [],
      "links": [],
      "tlp": "clear",
      "data": {},
      "error": {"code": 429, "type": "http", "message": "rate limited by the source"},
      "cached": false,
      "fetched_at": "2026-12-11T18:05:44Z"
    }
  ]
}
```

The envelope is the standard IOC response ([ADR-0013](adr/0013-standard-ioc-response.md)), the same shape whether one indicator or a hundred were looked up and the same shape MCP tools return: `results` carries one summary per indicator and says how many in `targets`; `entries` is the flat list with one object per (service, indicator). Every entry has the same fields. `status` is one of `ok`, `not_found`, `error`, `timeout` or `skipped`. On failure, `error` is the standard definition `{"code", "type", "message"}`: the HTTP status the source answered with (`null` when it never answered), the error `type`, and the caller-readable `message`. `data` is the vendor payload trimmed of bloat at the output boundary, untrusted; the stored result and both caches keep the entire original response ([ADR-0017](adr/0017-store-the-whole-response-trim-at-the-output.md)). TLP labels are lower case in JSON (`clear`, `green`), and the display label is `TLP:CLEAR` and so on. `query_tlp` records the OPSEC label of the question: there is no caller context to record ([ADR-0008](adr/0008-remove-chat-interfaces.md)).

A task answers with an id instead of an answer:

```sh
curl -s -X POST https://ravn.example.internal/v1/tasks\
  -H "Authorization: Bearer $RAVN_API_TOKEN"\
  -H "Content-Type: application/json"\
  -d '{"text": "8.8.8.8 example.com hxxps://example.com/login", "subscribers": ["siem"]}'
```

```json
{
  "id": "9f1d4b3e-58aa-4c07-9b1e-6f0c2d7a8e51",
  "kind": "bulk",
  "state": "queued",
  "created_at": "2026-12-11T18:05:43Z",
  "started_at": null,
  "finished_at": null,
  "query_tlp": "green",
  "text": "8.8.8.8 example.com hxxps://example.com/login",
  "targets": [
    {"id": "0b7c2f18-93d4-4a6e-8f51-2c9d7e4b1a30", "value": "8.8.8.8", "ioc_type": "ipv4", "lookup": "ip", "state": "pending", "result_id": null, "error": null},
    {"id": "5e2a91c7-4f0b-41d8-a37c-6b8e05d9f214", "value": "example.com", "ioc_type": "domain", "lookup": "domain", "state": "pending", "result_id": null, "error": null},
    {"id": "d4f60b93-1c58-42e7-95aa-7e3b18c602df", "value": "https://example.com/login", "ioc_type": "url", "lookup": "url", "state": "pending", "result_id": null, "error": null}
  ],
  "skipped": 0,
  "subscribers": ["siem"],
  "error": null,
  "counts": {"pending": 3, "running": 0, "finished": 0, "unsupported": 0, "failed": 0}
}
```

An indicator that no function accepts is `unsupported` with its reason, and `skipped` counts the ones over `RAVN_TASK_MAX_IOCS`. The subscribers named there receive the finished task document once it reaches `finished` or `failed` ([configuration.md](configuration.md#subscribers)).

`POST /v1/scan/{function}` answers `202` with a document of the same shape: `kind` is `scan`, `text` is empty, and there is exactly one target. The task finishes as soon as the vendor accepts the submission, and the submission's own scan id and link are in the finding, so nothing is polled afterwards:

```json
{
  "id": "c1a7d5f2-8b34-4e69-90ac-3d72f4e85b16",
  "kind": "scan",
  "state": "queued",
  "text": "",
  "targets": [
    {"id": "7f30ac62-5d1e-4b8f-a2c6-91e4d07b3c85", "value": "https://example.com/login", "ioc_type": "url", "lookup": "url", "state": "pending", "result_id": null, "error": null}
  ]
}
```

Task and target ids are UUIDv4s, and every event refers to a target by `target_id` ([ADR-0011](adr/0011-scans-are-tasks.md)). Nothing in a task is addressed by its position, so an event stays meaningful after the target list it indexes is reloaded.

Errors are HTTP-significant and shallow: `401` for a missing or wrong token, `403` when the query TLP forbids a scan, `404` for an unknown function, task or result, `422` for an indicator that fails validation, a CIDR block or range over `RAVN_CIDR_MAX_ADDRESSES`, a subscriber name that is not configured, or a TLP that is not a label. Everything a source does wrong ends up inside `findings`, never as a 5xx.

## 7. Configuration

All settings are `RAVN_*` environment variables, each also readable from a Docker secret file in `/run/secrets/`. The full reference is [configuration.md](configuration.md).

| Setting | Purpose |
|---|---|
| `RAVN_API_TOKEN` | Bearer token for every `/v1` call and for `/mcp`. Without it, both refuse everything |
| `RAVN_<PROVIDER>_API_KEY` / `_TOKEN` | Per-source credential. A source without one is disabled |
| `RAVN_ABUSECH_AUTH_KEY` | One key for all five abuse.ch endpoints |
| `RAVN_C99_API_KEY` | The c99.nl key. Credit-metered: one credit per call |
| `RAVN_PROVIDERS_DISABLED` | Comma-separated providers to switch off |
| `RAVN_DEFAULT_QUERY_TLP` | OPSEC label for queries that do not set one (default `GREEN`) |
| `RAVN_LOOKUPS_DIR` | Directory that adds to or overrides the built-in functions in `lookups/` |
| `RAVN_TASK_MAX_IOCS` | Indicators one task handles (default 20) |
| `RAVN_PROVIDER_TIMEOUT_SECONDS` | Per-source timeout (default 10) |
| `RAVN_LOOKUP_TIMEOUT_SECONDS` | Overall timeout for one lookup pass (default 15). A function's `timeout_seconds` overrides it |
| `RAVN_CIDR_MAX_ADDRESSES` | Most addresses `/v1/lookup/ip` may expand a CIDR block or range to (default 16) |
| `RAVN_EVENT_WAIT_MAX_SECONDS` | Longest `wait` the task event endpoint holds the request open (default 30) |
| `RAVN_RESULT_RETENTION` | How long results, tasks and task events are kept (default 24h) |
| `RAVN_CIRCUIT_FAILURES`, `RAVN_CIRCUIT_COOLDOWN_SECONDS` | Circuit breaker thresholds |
| `RAVN_LOG_LEVEL`, `RAVN_LOG_FILE`, `RAVN_LOG_STDOUT_FORMAT` | RFC 5424 levels; JSONL file; `text` or `json` |
| `RAVN_METRICS_ENABLED` | Expose `/metrics` |

Microsoft needs no configuration: no key, so a new `microsoft` provider is enabled as soon as it exists.

The settings that belonged to the removed interfaces (`RAVN_DISCORD_*`, `RAVN_MCP_ENABLED`, `RAVN_DEFAULT_LOCALE`, `RAVN_JOB_MAX_WAIT_SECONDS`, `RAVN_GREYNOISE_API_KEY`) no longer exist, and `RAVN_TASKS_DIR`, `RAVN_EXTRACT_MAX_IOCS` and `RAVN_TASK_TIMEOUT_SECONDS` were renamed by [ADR-0009](adr/0009-endpoint-families.md) and [ADR-0010](adr/0010-async-tasks-and-subscribers.md). An older deployment that still sets any of them starts normally: unknown `RAVN_*` variables are ignored, and a deployment that set `RAVN_TASKS_DIR` silently gets the built-in functions. `ravn --check` prints the functions and sources the configuration actually loaded.

## 8. What has to be built

| Item | Work |
|---|---|
| Have I Been Pwned provider | New adapter. Paid key; results are personal data, so TLP AMBER by default and off unless `RAVN_HIBP_API_KEY` is set |
| Criminal IP provider | New adapter. The API has per-plan endpoint access, so degrade gracefully when an endpoint returns a plan error instead of a data error |
| Microsoft MSRC provider | New adapter covering §5: CVE detail, affected products and KBs, and KB-number lookup. Joins the `vulnerability` function alongside NVD, VulnCheck, CISA KEV and EPSS. The `kb` indicator type already exists and `vulnerability` already accepts it, so a KB number answers an empty result until this provider lands |
| Verdict rules for Microsoft | `exploited: "Yes"` should raise the verdict to "Exploited in the wild" the same way CISA KEV does |

Order: Microsoft first (no credential, highest value against the existing `vulnerability` function), then HIBP, then Criminal IP.

## 9. Open questions

1. **Per-source endpoints?** `GET /v1/virustotal/{indicator}` would be simpler for scripts that want one vendor, but it doubles the API surface and bypasses the combined verdict. The function endpoints are the current design.
2. **HIBP by default?** It answers questions about people. Opt-in behind its own credential, or available whenever the key is present?
3. **Daily credit budgets.** Shodan, Criminal IP, VirusTotal and the eight c99.nl APIs are metered; c99 charges per call, and the `ip` and `domain` functions now ask it. Should Ravn enforce a daily cap per provider, or leave that to the account holder?
4. **Retention.** Stored results, tasks and task events all expire after `RAVN_RESULT_RETENTION` (24 h). Does the API need to keep results longer for exports, or tasks longer for audit?

## 10. Related documents

| Document | Contents |
|---|---|
| [requirements.md](requirements.md) | Numbered requirements with IDs (FR-…, NFR-…). Still valid except where ADR-0007 pauses an interface |
| [architecture.md](architecture.md) | Components, data model, TLP, security model, logging |
| [providers.md](providers.md) | Every source in detail: capabilities, auth, cost, rate limits, TLP |
| [configuration.md](configuration.md) | Environment variables, secrets, `feeds.yaml`, lookup files, `subscribers.yaml` |
| [adr/0007](adr/0007-api-first-scope.md) | The decision that made the API the product |
| [adr/0008](adr/0008-remove-chat-interfaces.md) | The decision that deleted the chat interfaces, CLI, MCP and i18n, and pruned the providers |
