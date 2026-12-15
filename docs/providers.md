# Intelligence sources (providers)

Every source Ravn talks to is a **provider**: one module in `src/ravn/providers/` behind a common interface ([architecture.md §5](architecture.md#5-providers)). To add one, follow the `add-provider` procedure ([.claude/skills/add-provider/SKILL.md](../.claude/skills/add-provider/SKILL.md)). It is plain Markdown and can be followed without an AI assistant.

**Legend**

- **Mode:**
  - **L** lookup (read-only)
  - **S** submit (sends data to the source, only from a `kind: scan` function's `submit` list)
  - **F** feed (imported into the local intel store)
  - **D** dataset (reference list downloaded and refreshed)
- **TLP:** the default label put on results from that source ([what TLP means](architecture.md#9-traffic-light-protocol-tlp)). Override with `RAVN_<PROVIDER>_TLP`.
- **Client:** the open-source SDK used, with its licence, or `httpx` for a thin client of our own. Which one and why: [ADR-0003](adr/0003-sdk-policy.md).
- **Phase:** **1** = current API scope · **2** = next · **3** = later ([project-description.md](project-description.md), [ADR-0007](adr/0007-api-first-scope.md), [ADR-0008](adr/0008-remove-chat-interfaces.md)).
- **TODO** marks a value that has not been verified yet. Check it against the vendor's documentation before relying on it, and update this file.

Rate limits and prices change. The vendor documentation always wins.

**Enabling a source.** A provider runs only when its credential is set; otherwise it is
disabled and every row it would have answered says `not configured: set RAVN_<NAME>`
([configuration.md § Credentials](configuration.md#credentials)). Sources that answer without a
key (`local_intel`, `attack`, `epss`, `cisa_kev`) are always on, and `urlscan` (search) and `nvd`
declare a free tier. Run `ravn --check` to see which providers are on and which variable each
one is missing.

## Names in lookup files (implemented in v0.1)

Lookup files and `RAVN_PROVIDERS_DISABLED` refer to providers by these names. Everything else
in this document is planned.

| Name | Source | Module |
|---|---|---|
| `local_intel` | Local intel store (TAXII, MISP feeds, imports) | `providers/local.py` |
| `attack` | MITRE ATT&CK knowledge base | `providers/local.py` |
| `abuseipdb` | AbuseIPDB | `providers/abuseipdb.py` |
| `c99_subdomains`, `c99_whois`, `c99_host2ip`, `c99_ip2domains`, `c99_ip_reputation`, `c99_tor`, `c99_waf`, `c99_phone` | c99.nl (one key, credit-metered) | `providers/c99.py` |
| `ipinfo` | ipinfo (`lite` tier) | `providers/ipinfo.py` |
| `shodan` | Shodan | `providers/shodan.py` |
| `abusech_urlhaus`, `abusech_threatfox`, `abusech_malwarebazaar`, `abusech_yaraify` | abuse.ch platforms (one Auth-Key) | `providers/abusech.py` |
| `otx` | AlienVault OTX | `providers/otx.py` |
| `misp` | MISP (our instance) | `providers/misp.py` |
| `urlscan` | urlscan.io (search, and a new scan when submitted) | `providers/urlscan.py` |
| `urlquery` | urlquery.net (report search only) | `providers/urlquery.py` |
| `virustotal` | VirusTotal (lookup, and upload when submitted) | `providers/virustotal.py` |
| `nvd`, `vulncheck`, `epss`, `cisa_kev` | NVD, VulnCheck, FIRST EPSS, CISA KEV | `providers/vulnerabilities.py` |

The six built-in functions in `lookups/` call these providers:

| Function | Kind | Providers |
|---|---|---|
| `ip` | lookup | local_intel, abuseipdb (`max_age_days: 90`), ipinfo, shodan, abusech_threatfox, abusech_urlhaus, otx, misp, c99_ip_reputation, c99_ip2domains, c99_tor |
| `domain` | lookup | local_intel, abusech_urlhaus, abusech_threatfox, virustotal, urlscan, otx, misp, c99_subdomains, c99_whois, c99_host2ip |
| `url` | lookup | local_intel, abusech_urlhaus, abusech_threatfox, virustotal, urlscan, urlquery, otx, misp |
| `url` | scan | the `url` lookup, then submits to urlscan and virustotal when no source had a report |
| `hash` | lookup | local_intel, virustotal, abusech_malwarebazaar, abusech_yaraify, abusech_threatfox, otx, misp |
| `vulnerability` | lookup | nvd, cisa_kev, vulncheck, epss, otx, misp, local_intel |

There is no `attack` or `misp` function: ATT&CK is a feed and MISP is a source other functions
ask, so both are providers, not questions of their own. `c99` is not a function either; its
eight sources answer `ip` and `domain`, and each call spends a c99 credit.

## IP and network reputation

| Provider | Capabilities | IoC types | Mode | Auth / cost | Rate limit | TLP | Client | Phase | Docs |
|---|---|---|---|---|---|---|---|---|---|
| AbuseIPDB | Abuse confidence score, report history | ipv4, ipv6 | L (S: report, phase 3) | API key; free tier | Free: 1 000 checks/day | CLEAR | httpx | 1 | https://docs.abuseipdb.com |
| ipinfo (tiers `lite` / `max`) | Geolocation, ASN, organisation. `max` adds privacy flags (VPN/proxy/hosting) and more | ipv4, ipv6 | L | Token. `lite` free, `max` paid | `lite`: 10/s self-imposed (vendor limit TODO: verify) | CLEAR | `ipinfo` (Apache-2.0) | 1 (lite), 2 (max, not implemented) | https://ipinfo.io/developers/lite-api · https://ipinfo.io/developers/max-api |
| Shodan | Open ports, banners, known vulnerabilities, search | ipv4 | L | API key; paid membership for full API | 1 request/s; query credits | CLEAR | `shodan` (MIT) | 1 | https://developer.shodan.io/api |
| CriminalIP | IP/domain risk score, open ports, vulnerabilities. Endpoint access depends on the plan, so a "plan" error must not be reported as a data error | ipv4, domain | L | API key; free tier with credits | Monthly credits (TODO: verify) | CLEAR | httpx | 2 (no module yet) | https://www.criminalip.io/developer/api |
| c99 IP Reputation (`c99_ip_reputation`) | Is the address on known malicious-IP lists? | ipv4, ipv6 | L | `RAVN_C99_API_KEY`; one credit per call | 1 request/s (self-imposed) | CLEAR | httpx | 1 | https://api.c99.nl |
| c99 Tor Checker (`c99_tor`) | Is the address a Tor exit node? | ipv4 | L | same key | 1 request/s | CLEAR | httpx | 1 | https://api.c99.nl |
| c99 IP to Domains (`c99_ip2domains`) | Reverse-IP: domains hosted on the address | ipv4, ipv6 | L | same key | 1 request/s | CLEAR | httpx | 1 | https://api.c99.nl |

## Domains and URLs

| Provider | Capabilities | IoC types | Mode | Auth / cost | Rate limit | TLP | Client | Phase | Docs |
|---|---|---|---|---|---|---|---|---|---|
| urlscan.io | Search existing scans (L). New scan (S, visibility `private` by default), used by `/v1/scan/url` | url, domain, ipv4, ipv6 | L, S | Search works without a key; API key for higher quota and scans | Per-account quotas; 60/min self-imposed | GREEN | httpx | 1 (search), 1 (scan) | https://docs.urlscan.io/apis/urlscan-openapi/generic |
| urlquery.net | URL analysis report search (L). Report submission is deliberately not implemented: it would publish the URL to other accounts | url | L | `RAVN_URLQUERY_API_KEY` | `TODO: verify`: plan-dependent, so 10/min, 100/h, 500/day | GREEN | httpx | 1 | https://docs.urlquery.net/docs/api/overview |

| c99 Subdomain Finder (`c99_subdomains`) | Subdomain enumeration, and CloudFlare resolution in the same call. `realtime=true` is available but not sent | domain | L | `RAVN_C99_API_KEY`; one credit per call | 1 request/s; the scan itself is slow (45 s timeout) | CLEAR | httpx | 1 | https://api.c99.nl |
| c99 WHOIS (`c99_whois`) | Registration data as JSON | domain | L | same key | 1 request/s | CLEAR | httpx | 1 | https://api.c99.nl |
| c99 Host to IP (`c99_host2ip`) | The server address behind a hostname | domain | L | same key | 1 request/s | CLEAR | httpx | 1 | https://api.c99.nl |
| c99 WAF Detector (`c99_waf`) | Which web application firewall fronts the site | url | L | same key | 1 request/s | CLEAR | httpx | 1 | https://api.c99.nl |
## Files and malware

| Provider | Capabilities | IoC types | Mode | Auth / cost | Rate limit | TLP | Client | Phase | Docs |
|---|---|---|---|---|---|---|---|---|---|
| VirusTotal | File, URL, domain and IP reports (L). URL analysis and file upload (S, upload only when `RAVN_VIRUSTOTAL_ALLOW_UPLOAD=true`), used by `/v1/scan/url` | md5, sha1, sha256, url, domain, ipv4, ipv6 | L, S | API key. Public API (free, non-commercial) or premium | Public: 4 requests/min, 500/day | GREEN | `vt-py` (Apache-2.0) | 1 (lookup), 1 (scan) | https://docs.virustotal.com/reference |
| abuse.ch | One adapter, one **Auth-Key** (mandatory since 2025-06-30, free via auth.abuse.ch). Sub-sources are listed below | see below | L (S: phase 2/3, not implemented) | Free Auth-Key | Fair use; 60/min self-imposed | CLEAR | httpx | 1 | https://abuse.ch/ |
| ↳ Hunting | Cross-platform lookup across all abuse.ch platforms | ipv4, domain, url, hashes | L | Auth-Key | | CLEAR | httpx | 2 (TODO: verify the request format; not used yet) | https://hunting.abuse.ch/api/ |
| ↳ MalwareBazaar (tiers `community` / `business`) | Malware samples, metadata and signatures by hash. `business` is the Spamhaus commercial tier | md5, sha1, sha256 | L | Auth-Key; `business` paid | | CLEAR (`business`: AMBER) | httpx | 1 | https://bazaar.abuse.ch/api/ · https://www.spamhaus.com/data-access/abusech-api/ |
| ↳ URLhaus | Malware distribution URLs and hosts | url, domain, ipv4 | L (S: submit URL, phase 3) | Auth-Key | | CLEAR | httpx | 1 | https://urlhaus.abuse.ch/api/ |
| ↳ ThreatFox | IoC sharing (C2, payload URLs, hashes), malware family | ipv4, domain, url, hashes | L (S: submit IoC, phase 2) | Auth-Key | | CLEAR | httpx | 1 | https://threatfox.abuse.ch/api/ |
| ↳ YARAify | YARA scan results and rule matches for a hash | md5, sha1, sha256 | L | Auth-Key | | CLEAR | httpx | 1 | https://yaraify.abuse.ch/api/ |
| Malpedia | Malware family descriptions, actors, YARA rules, references | malware family, sha256 | L | Free account / API key for more data | TODO | GREEN | httpx (TODO: check `malpedia-client` licence) | 2 | https://malpedia.caad.fkie.fraunhofer.de/usage/api |
| ransomwhe.re | Bitcoin addresses linked to ransomware payments | btc | L / D | None | Fair use | CLEAR | httpx | 2 | https://ransomwhe.re/ (TODO: confirm API/export endpoint) |

## Vulnerabilities

| Provider | Capabilities | IoC types | Mode | Auth / cost | Rate limit | TLP | Client | Phase | Docs |
|---|---|---|---|---|---|---|---|---|---|
| NVD | CVE description, CVSS, CWE, CPE, references | cve | L | API key optional (recommended) | 5 requests/30 s without key, 50/30 s with key | CLEAR | httpx (no vendor SDK; `nvdlib` is third-party) | 1 | https://nvd.nist.gov/developers/vulnerabilities |
| VulnCheck | Enriched CVE data, VulnCheck KEV, exploit and threat-actor intel | cve | L | API key; free community tier | 60/min self-imposed (TODO: verify vendor limit) | GREEN | httpx (TODO: check official SDK licence) | 1 | https://docs.vulncheck.com/api/v3 |
| CISA KEV | Known Exploited Vulnerabilities catalog: is this CVE exploited in the wild? | cve | D | None | Static JSON; refreshed every 12 h | CLEAR | httpx | 1 | https://www.cisa.gov/known-exploited-vulnerabilities-catalog |
| FIRST EPSS | Exploit Prediction Scoring System: probability and percentile | cve | L | None | 60/min self-imposed (TODO: verify vendor limit) | CLEAR | httpx | 1 | https://www.first.org/epss/api |
| CIRCL Vulnerability-Lookup | Aggregated vulnerability data (CVE, GHSA, vendor advisories) and sightings | cve | L | None for reading | Fair use | CLEAR | httpx (TODO: check `pyvulnerabilitylookup` licence) | 2 | https://vulnerability.circl.lu/ |
| GitHub Advisory Database | Reviewed advisories for open-source ecosystems: affected packages and versions, GHSA↔CVE mapping | cve, ghsa | L | None; token optional for higher limits | 60 requests/h without token, 5 000/h with | CLEAR | httpx | 2 | https://docs.github.com/en/rest/security-advisories/global-advisories |
| Dependency-Track (internal) | Which of **our** projects and components are affected by a CVE | cve | L | API key (self-hosted) | n/a | AMBER+STRICT | httpx | 2 | https://docs.dependencytrack.org/integrations/rest-api/ |
| Microsoft MSRC (Security Update Guide) | Microsoft CVE detail, affected products, fixed builds and KB articles; lookup by KB number. No credential. See [project-description.md §5](project-description.md#5-microsoft-cve-and-kb-lookups) | cve, kb | L | None | Undocumented; cache hard | CLEAR | httpx | 2 (no module yet) | https://github.com/microsoft/MSRC-Microsoft-Security-Updates-API · https://api.msrc.microsoft.com/sug/v2.0/en-US/$metadata |
| Microsoft CVRF | Monthly release documents bundling a month of CVEs and KBs as CVRF XML. Coarser than SUG; use SUG for per-CVE detail | cve | L | None | Undocumented | CLEAR | httpx | 2 | https://api.msrc.microsoft.com/cvrf/v3.0/updates |

## Threat-intel platforms, feeds and passive DNS

| Provider | Capabilities | IoC types | Mode | Auth / cost | Rate limit | TLP | Client | Phase | Docs |
|---|---|---|---|---|---|---|---|---|---|
| MISP (our instance) | Attribute search (L), add event/sighting (S), feed sync (F). See [architecture.md §10](architecture.md#10-threat-intel-formats-and-the-local-intel-store) | all | L, S, F | API key (self-hosted) | 5/s self-imposed | From event tags; AMBER if untagged | httpx (REST API; [ADR-0005](adr/0005-misp-over-rest.md)) | 1 (search, feeds), 2 (add) | https://www.misp-project.org/openapi/ |
| MISP feeds | Public MISP-format feeds, e.g. CIRCL OSINT | all | F | None (public feeds) | n/a | From event tags | httpx | 1 | https://www.circl.lu/doc/misp/feed-osint/ |
| TAXII 2.1 servers | Any TAXII 2.1 collection configured in `feeds.yaml` | all | F | Per feed | Per feed | From object markings, else the feed's `default_tlp` | `taxii2-client`, `stix2` (BSD-3-Clause) | 1 | https://docs.oasis-open.org/cti/taxii/v2.1/taxii-v2.1.html |
| MITRE ATT&CK | Techniques, tactics, groups, software, mitigations (the `attack` provider; no lookup function accepts an ATT&CK ID today — ADR-0009) | attack | F (TAXII) / D (STIX bundle) | None | n/a | CLEAR | `taxii2-client`, `stix2` | 1 | https://attack.mitre.org/resources/attack-data-and-tools/ · https://github.com/mitre-attack/attack-stix-data |
| AlienVault OTX | Pulses and related indicators | ipv4, ipv6, domain, url, hashes, cve | L | Free API key | 60/min self-imposed (TODO: verify vendor limit) | CLEAR | `OTXv2` (Apache-2.0) | 1 | https://otx.alienvault.com/assets/static/external_api.html |
| CIRCL Passive DNS | Historical DNS resolutions | domain, ipv4, ipv6 | L | Account for vetted users | TODO | AMBER | httpx | 2 | https://www.circl.lu/services/passive-dns/ |
| mnemonic PassiveDNS | Historical DNS resolutions | domain, ipv4, ipv6 | L | Limited without key; API key for more | TODO | GREEN | httpx | 2 | https://passivedns.mnemonic.no/ (TODO: link API reference) |
| Have I Been Pwned | Breaches for an email address; domain search (needs domain verification) | email, domain | L | Paid API key | Per subscription | AMBER (personal data) | httpx | 2 (no module yet) | https://haveibeenpwned.com/API/v3 |
| c99 Phone Lookup (`c99_phone`) | Validity, country and carrier for a number in E.164 form | phone | L | same key | 1 request/s | AMBER (personal data) | httpx | 1 | https://api.c99.nl |

## News

| Provider | Capabilities | IoC types | Mode | Auth / cost | Rate limit | TLP | Client | Phase | Docs |
|---|---|---|---|---|---|---|---|---|---|
| FreshRSS (self-hosted) | Search our aggregated security news by keyword, CVE or actor | text, cve | L | API password (Google Reader API) | n/a | CLEAR | httpx | 2 | https://freshrss.github.io/FreshRSS/en/developers/06_GoogleReader_API.html |

## Removed sources

The first six were deleted by [ADR-0008](adr/0008-remove-chat-interfaces.md): their modules, fixtures and task entries are gone from the tree. `RAVN_GREYNOISE_API_KEY` is gone too; an old deployment that still sets it starts normally, because unknown `RAVN_*` variables are ignored.

| Source | Reason |
|---|---|
| GreyNoise Community | Removed by ADR-0008: not on the agreed source list |
| RDAP | Removed by ADR-0008: not on the agreed source list |
| crt.sh | Removed by ADR-0008: not on the agreed source list |
| CIRCL hashlookup | Removed by ADR-0008: not on the agreed source list |
| Tor exit list | Removed by ADR-0008: not on the agreed source list |
| Cloud provider IP ranges | Removed by ADR-0008: not on the agreed source list |
| abuse.ch SSL Blacklist (SSLBL) | Retired in stages during 2025: the IP blocklist was deprecated in January, the RPZ feed in February, and the last remaining feed stopped updating in mid-2025. It was a downloadable list, not a lookup API |
| VX Underground | No lookup API. Pulling malware samples into Ravn is a liability, and MalwareBazaar already covers sample lookups by hash |

## Candidates (not committed)

| Source | Why it could be useful |
|---|---|
| ransomware.live | Ransomware groups and victim posts |
| Hatching Triage | Sandbox reports by hash |
| Hybrid Analysis | Sandbox reports by hash |
| OSV.dev | Open-source vulnerability database (overlaps with GitHub Advisory) |
