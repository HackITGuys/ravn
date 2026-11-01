# Intelligence sources (providers)

Every source Ravn talks to is a **provider**: one module in `src/ravn/providers/` behind a common interface ([architecture.md §5](architecture.md#5-providers)). To add one, follow the `add-provider` procedure ([.claude/skills/add-provider/SKILL.md](../.claude/skills/add-provider/SKILL.md)). It is plain Markdown and can be followed without an AI assistant.

**Legend**

- **Mode:**
  - **L** lookup (read-only)
  - **S** submit (sends data to the source, needs a `kind: submit` task)
  - **F** feed (imported into the local intel store)
  - **D** dataset (reference list downloaded and refreshed)
- **TLP:** the default label put on results from that source ([what TLP means](architecture.md#9-traffic-light-protocol-tlp)). Override with `RAVN_<PROVIDER>_TLP`.
- **Client:** the open-source SDK used, with its licence, or `httpx` for a thin client of our own ([ADR-0003](adr/0003-sdk-policy.md)).
- **Phase:** **1** = v1 · **2** = v1.x · **3** = later.
- **TODO** marks a value that has not been verified yet. Check it against the vendor's documentation before relying on it, and update this file.

Rate limits and prices change. The vendor documentation always wins.

## Names in task files (implemented in v0.1)

Task files and `RAVN_PROVIDERS_DISABLED` refer to providers by these names. Everything else in
this document is planned.

| Name | Source | Module |
|---|---|---|
| `local_intel` | Local intel store (TAXII, MISP feeds, imports) | `providers/local.py` |
| `attack` | MITRE ATT&CK knowledge base | `providers/local.py` |
| `abuseipdb` | AbuseIPDB | `providers/abuseipdb.py` |
| `greynoise` | GreyNoise Community | `providers/greynoise.py` |
| `ipinfo` | ipinfo (`lite` tier) | `providers/ipinfo.py` |
| `shodan` | Shodan | `providers/shodan.py` |
| `abusech_urlhaus`, `abusech_threatfox`, `abusech_malwarebazaar`, `abusech_yaraify` | abuse.ch platforms (one Auth-Key) | `providers/abusech.py` |
| `otx` | AlienVault OTX | `providers/otx.py` |
| `misp` | MISP (our instance) | `providers/misp.py` |
| `rdap` | RDAP | `providers/rdap.py` |
| `crtsh` | crt.sh | `providers/crtsh.py` |
| `urlscan` | urlscan.io (search) | `providers/urlscan.py` |
| `virustotal` | VirusTotal (lookup) | `providers/virustotal.py` |
| `circl_hashlookup` | CIRCL hashlookup | `providers/circl_hashlookup.py` |
| `nvd`, `vulncheck`, `epss`, `cisa_kev` | NVD, VulnCheck KEV, FIRST EPSS, CISA KEV | `providers/vulnerabilities.py` |
| `tor_exits`, `cloud_ranges` | Tor exit list, cloud ranges (AWS, Google Cloud, Cloudflare) | `providers/datasets.py` |

## IP and network reputation

| Provider | Capabilities | IoC types | Mode | Auth / cost | Rate limit | TLP | Client | Phase | Docs |
|---|---|---|---|---|---|---|---|---|---|
| AbuseIPDB | Abuse confidence score, report history | ipv4, ipv6 | L (S: report, phase 3) | API key; free tier | Free: 1 000 checks/day | CLEAR | httpx | 1 | https://docs.abuseipdb.com |
| GreyNoise Community | Is this IP internet background noise (mass scanner) or a known benign service? A big false-positive reducer | ipv4 | L | Works without a key; a free community key raises the quota | Small community quota (TODO: verify) | CLEAR | httpx | 1 | https://docs.greynoise.io/ |
| ipinfo (tiers `lite` / `max`) | Geolocation, ASN, organisation. `max` adds privacy flags (VPN/proxy/hosting) and more | ipv4, ipv6 | L | Token. `lite` free, `max` paid | `lite`: unlimited (TODO: verify) | CLEAR | httpx | 1 (lite), 2 (max, not implemented) | https://ipinfo.io/developers/lite-api · https://ipinfo.io/developers/max-api |
| Shodan | Open ports, banners, known vulnerabilities, search | ipv4 | L | API key; paid membership for full API | 1 request/s; query credits | CLEAR | httpx | 1 | https://developer.shodan.io/api |
| CriminalIP | IP/domain risk score, open ports, vulnerabilities | ipv4, domain | L | API key; free tier with credits | Monthly credits (TODO: verify) | CLEAR | httpx | 2 | https://search.criminalip.io/developer/filters-and-tags/filters (TODO: confirm API reference URL) |
| c99.nl | Reverse IP, subdomain finder, WHOIS and other OSINT tools | ipv4, domain | L | API key; paid | TODO | CLEAR | httpx | 2 | https://api.c99.nl |

## Domains, URLs and certificates

| Provider | Capabilities | IoC types | Mode | Auth / cost | Rate limit | TLP | Client | Phase | Docs |
|---|---|---|---|---|---|---|---|---|---|
| RDAP | Registration data (registrar, dates, status, abuse contact). The standard replacement for WHOIS | domain, ipv4, ipv6, asn | L | None | Per registry; cache long | CLEAR | httpx (IANA bootstrap) | 1 | https://data.iana.org/rdap/ · RFC 9082/9083 |
| crt.sh | Certificate Transparency: certificates and subdomains seen in CT logs | domain | L | None | Fair use; often slow, so cache long | CLEAR | httpx | 1 | https://crt.sh/ |
| urlscan.io | Search existing scans (L). New scan (S, visibility `private` by default) | url, domain, ipv4, ipv6 | L, S | Search works without a key; API key for higher quota and scans | Per-account quotas | GREEN | httpx | 1 (search), 2 (scan) | https://docs.urlscan.io/apis/urlscan-openapi/generic |
| urlquery.net | URL analysis report search (L), submit (S) | url | L, S | API key | TODO | GREEN | httpx | 2 | https://docs.urlquery.net/docs/api/overview |

## Files and malware

| Provider | Capabilities | IoC types | Mode | Auth / cost | Rate limit | TLP | Client | Phase | Docs |
|---|---|---|---|---|---|---|---|---|---|
| VirusTotal | File, URL, domain and IP reports (L). File upload (S, disabled unless `RAVN_VIRUSTOTAL_ALLOW_UPLOAD=true`) | md5, sha1, sha256, url, domain, ipv4, ipv6 | L, S | API key. Public API (free, non-commercial) or premium | Public: 4 requests/min, 500/day | GREEN | httpx | 1 (lookup), 2 (upload) | https://docs.virustotal.com/reference |
| abuse.ch | One adapter, one **Auth-Key** (mandatory since 2025-06-30, free via auth.abuse.ch). Sub-sources are listed below | see below | L, S | Free Auth-Key | Fair use | CLEAR | httpx | 1 | https://abuse.ch/ |
| ↳ Hunting | Cross-platform lookup across all abuse.ch platforms | ipv4, domain, url, hashes | L | Auth-Key | | CLEAR | httpx | 2 (TODO: verify the request format; not used yet) | https://hunting.abuse.ch/api/ |
| ↳ MalwareBazaar (tiers `community` / `business`) | Malware samples, metadata and signatures by hash. `business` is the Spamhaus commercial tier | md5, sha1, sha256 | L | Auth-Key; `business` paid | | CLEAR (`business`: AMBER) | httpx | 1 | https://bazaar.abuse.ch/api/ · https://www.spamhaus.com/data-access/abusech-api/ |
| ↳ URLhaus | Malware distribution URLs and hosts | url, domain, ipv4 | L (S: submit URL, phase 3) | Auth-Key | | CLEAR | httpx | 1 | https://urlhaus.abuse.ch/api/ |
| ↳ ThreatFox | IoC sharing (C2, payload URLs, hashes), malware family | ipv4, domain, url, hashes | L (S: submit IoC, phase 2) | Auth-Key | | CLEAR | httpx | 1 | https://threatfox.abuse.ch/api/ |
| ↳ YARAify | YARA scan results and rule matches for a hash | md5, sha1, sha256 | L | Auth-Key | | CLEAR | httpx | 1 | https://yaraify.abuse.ch/api/ |
| CIRCL hashlookup | Known-good check against NSRL and other sets. Flags a hash as a known legitimate file | md5, sha1, sha256 | L | None | Fair use | CLEAR | httpx | 1 | https://hashlookup.circl.lu/ |
| Malpedia | Malware family descriptions, actors, YARA rules, references | malware family, sha256 | L | Free account / API key for more data | TODO | GREEN | httpx (TODO: check `malpedia-client` licence) | 2 | https://malpedia.caad.fkie.fraunhofer.de/usage/api |
| ransomwhe.re | Bitcoin addresses linked to ransomware payments | btc | L / D | None | Fair use | CLEAR | httpx | 2 | https://ransomwhe.re/ (TODO: confirm API/export endpoint) |

## Vulnerabilities

| Provider | Capabilities | IoC types | Mode | Auth / cost | Rate limit | TLP | Client | Phase | Docs |
|---|---|---|---|---|---|---|---|---|---|
| NVD | CVE description, CVSS, CWE, CPE, references | cve | L | API key optional (recommended) | 5 requests/30 s without key, 50/30 s with key | CLEAR | httpx | 1 | https://nvd.nist.gov/developers/vulnerabilities |
| VulnCheck | Enriched CVE data, VulnCheck KEV, exploit and threat-actor intel | cve | L | API key; free community tier | TODO | GREEN | httpx (TODO: check official SDK licence) | 1 | https://docs.vulncheck.com/api/v3 |
| CISA KEV | Known Exploited Vulnerabilities catalog: is this CVE exploited in the wild? | cve | D | None | Static JSON; refresh daily | CLEAR | httpx | 1 | https://www.cisa.gov/known-exploited-vulnerabilities-catalog |
| FIRST EPSS | Exploit Prediction Scoring System: probability and percentile | cve | L | None | Fair use (TODO: verify) | CLEAR | httpx | 1 | https://www.first.org/epss/api |
| CIRCL Vulnerability-Lookup | Aggregated vulnerability data (CVE, GHSA, vendor advisories) and sightings | cve | L | None for reading | Fair use | CLEAR | httpx (TODO: check `pyvulnerabilitylookup` licence) | 2 | https://vulnerability.circl.lu/ |
| GitHub Advisory Database | Reviewed advisories for open-source ecosystems: affected packages and versions, GHSA↔CVE mapping | cve, ghsa | L | None; token optional for higher limits | 60 requests/h without token, 5 000/h with | CLEAR | httpx | 2 | https://docs.github.com/en/rest/security-advisories/global-advisories |
| Dependency-Track (internal) | Which of **our** projects and components are affected by a CVE | cve | L | API key (self-hosted) | n/a | AMBER+STRICT | httpx | 2 | https://docs.dependencytrack.org/integrations/rest-api/ |

## Threat-intel platforms, feeds and passive DNS

| Provider | Capabilities | IoC types | Mode | Auth / cost | Rate limit | TLP | Client | Phase | Docs |
|---|---|---|---|---|---|---|---|---|---|
| MISP (our instance) | Attribute search (L), add event/sighting (S), feed sync (F). See [architecture.md §10](architecture.md#10-threat-intel-formats-and-the-local-intel-store) | all | L, S, F | API key (self-hosted) | n/a | From event tags; AMBER if untagged | httpx (REST API; [ADR-0005](adr/0005-misp-over-rest.md)) | 1 (search), 2 (add, feeds) | https://www.misp-project.org/openapi/ |
| MISP feeds | Public MISP-format feeds, e.g. CIRCL OSINT | all | F | None (public feeds) | n/a | From event tags | httpx | 2 | https://www.circl.lu/doc/misp/feed-osint/ |
| TAXII 2.1 servers | Any TAXII 2.1 collection configured in `feeds.yaml` | all | F | Per feed | Per feed | From object markings, else the feed's `default_tlp` | `taxii2-client`, `stix2` (BSD-3-Clause) | 1 | https://docs.oasis-open.org/cti/taxii/v2.1/taxii-v2.1.html |
| MITRE ATT&CK | Techniques, tactics, groups, software, mitigations (`attack` task) | attack | F (TAXII) / D (STIX bundle) | None | n/a | CLEAR | `taxii2-client`, `stix2` | 1 | https://attack.mitre.org/resources/attack-data-and-tools/ · https://github.com/mitre-attack/attack-stix-data |
| AlienVault OTX | Pulses and related indicators | ipv4, ipv6, domain, url, hashes, cve | L | Free API key | TODO | CLEAR | httpx (TODO: check `OTXv2` SDK licence) | 1 | https://otx.alienvault.com/assets/static/external_api.html |
| CIRCL Passive DNS | Historical DNS resolutions | domain, ipv4, ipv6 | L | Account for vetted users | TODO | AMBER | httpx | 2 | https://www.circl.lu/services/passive-dns/ |
| mnemonic PassiveDNS | Historical DNS resolutions | domain, ipv4, ipv6 | L | Limited without key; API key for more | TODO | GREEN | httpx | 2 | https://passivedns.mnemonic.no/ (TODO: link API reference) |
| Have I Been Pwned | Breaches for an email address; domain search (needs domain verification) | email, domain | L | Paid API key | Per subscription | AMBER (personal data) | httpx | 2 | https://haveibeenpwned.com/API/v3 |

## Context datasets

These are downloaded on a schedule and checked locally, so no query leaves Ravn.

| Provider | Capabilities | IoC types | Mode | Auth / cost | Refresh | TLP | Client | Phase | Docs |
|---|---|---|---|---|---|---|---|---|---|
| Tor exit list | Is this IP a Tor exit node? | ipv4 | D | None | Hourly | CLEAR | httpx | 1 | https://check.torproject.org/torbulkexitlist |
| Cloud provider IP ranges | Does this IP belong to AWS, Google Cloud, Azure or Cloudflare, and which service/region? | ipv4, ipv6 | D | None | Daily | CLEAR | httpx | 1 | AWS https://ip-ranges.amazonaws.com/ip-ranges.json · Google Cloud https://www.gstatic.com/ipranges/cloud.json · Azure "Service Tags" download (TODO: stable URL) · Cloudflare https://www.cloudflare.com/ips/ |

## News

| Provider | Capabilities | IoC types | Mode | Auth / cost | Rate limit | TLP | Client | Phase | Docs |
|---|---|---|---|---|---|---|---|---|---|
| FreshRSS (self-hosted) | Search our aggregated security news by keyword, CVE or actor | text, cve | L | API password (Google Reader API) | n/a | CLEAR | httpx | 2 | https://freshrss.github.io/FreshRSS/en/developers/06_GoogleReader_API.html |

## Removed sources

| Source | Reason |
|---|---|
| abuse.ch SSL Blacklist (SSLBL) | Retired in stages during 2025: the IP blocklist was deprecated in January, the RPZ feed in February, and the last remaining feed stopped updating in mid-2025. It was a downloadable list, not a lookup API |
| VX Underground | No lookup API. Pulling malware samples into a chat bot is a liability, and MalwareBazaar already covers sample lookups by hash |

## Candidates (not committed)

| Source | Why it could be useful |
|---|---|
| ransomware.live | Ransomware groups and victim posts |
| Hatching Triage | Sandbox reports by hash |
| Hybrid Analysis | Sandbox reports by hash |
| OSV.dev | Open-source vulnerability database (overlaps with GitHub Advisory) |

## Chat platforms

Chat platforms are **adapters**, not providers. Each platform integration, current and planned, is described in [platform.md](platform.md).
