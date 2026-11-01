# Commands and tasks

Every command is a **task**, defined in a YAML file in `tasks/` ([configuration.md](configuration.md#task-files)). In Discord, tasks are subcommands of `/ravn`. The same tasks are available through the REST API (`POST /v1/tasks/<task>`), the MCP server (one tool per task) and the CLI (`ravn lookup <task> <value>`).

Everyone who can use Ravn can run every task, in any channel, thread or DM ([architecture.md §7](architecture.md#7-access)). To limit who can use it, use Discord's own settings ([platform.md](platform.md#discord-v1)).

## Task catalogue

The **Sources** column lists the default providers in each task file. Sources marked ² arrive in phase 2 ([providers.md](providers.md)). `local_intel` is the local intel store (TAXII, MISP feeds and imports).

**Phase-2 tasks are not available yet:** `url-scan`, `email`, `btc`, `ransomware` and `news`. Their providers do not exist yet. Every other task in the table is implemented. On the CLI, `ravn lookup extract "<text>"` runs `extract`.

| Task | Usage | Accepts | Sources | Kind | Phase |
|---|---|---|---|---|---|
| `ip` | `/ravn ip <address>` | ipv4, ipv6 | local_intel, AbuseIPDB, GreyNoise, ipinfo, Shodan, ThreatFox, URLhaus, OTX, MISP, RDAP, Tor exit list, cloud ranges · CriminalIP², c99 reverse IP², passive DNS² | lookup | 1 |
| `domain` | `/ravn domain <domain>` | domain | local_intel, RDAP, crt.sh, URLhaus, ThreatFox, VirusTotal, urlscan.io (search), OTX, MISP · c99 subdomains², CriminalIP², passive DNS² | lookup | 1 |
| `url` | `/ravn url <url>` | url | local_intel, URLhaus, ThreatFox, VirusTotal, urlscan.io (search), OTX, MISP · urlquery.net (search)² | lookup | 1 |
| `url-scan` | `/ravn url-scan <url> [visibility]` | url | urlscan.io (scan, `private` by default) · urlquery.net² | **submit** | 2 |
| `hash` | `/ravn hash <hash>` | md5, sha1, sha256, sha512 | local_intel, VirusTotal, MalwareBazaar, YARAify, ThreatFox, CIRCL hashlookup, OTX, MISP · Malpedia² | lookup | 1 |
| `cve` | `/ravn cve <CVE-ID>` | cve | NVD, CISA KEV, VulnCheck, FIRST EPSS, OTX, MISP, local_intel · CIRCL Vulnerability-Lookup², GitHub Advisory², Dependency-Track² ("are we affected?") | lookup | 1 |
| `email` | `/ravn email <address>` | email | Have I Been Pwned², local_intel, MISP | lookup | 2 |
| `attack` | `/ravn attack <ID or name>` | ATT&CK ID (e.g. `T1059.001`, `G0016`), name | MITRE ATT&CK (local) | lookup | 1 |
| `btc` | `/ravn btc <address>` | btc | ransomwhe.re², local_intel, MISP | lookup | 2 |
| `ransomware` | `/ravn ransomware <family or group>` | text | Malpedia², MITRE ATT&CK, ThreatFox (recent IoCs for the family) | lookup | 2 |
| `news` | `/ravn news <keyword or CVE>` | text, cve | FreshRSS² | lookup | 2 |
| `misp` | `/ravn misp <value>` | any IoC | MISP | lookup | 1 |
| `extract` | `/ravn extract <text>`, or right-click a message → *Ravn: extract & enrich* | free text | Finds every IoC (up to `RAVN_EXTRACT_MAX_IOCS`) and runs the matching task for each one, in a condensed form | lookup | 1 |
| `export` | `/ravn export <stix\|misp\|json> [result-id]` | — | Your latest result in this channel, or the given result, as a STIX 2.1 bundle, a MISP event or JSON | — | 1 |
| `import` | `/ravn import <file> [tlp]` | STIX 2.1 bundle or MISP event JSON | Adds indicators to the local intel store (feed `import`). `tlp` is required if the file has no TLP markings | — | 1 |
| `feeds` | `/ravn feeds` | — | Lists TAXII and MISP feeds: last sync, number of objects, last error | — | 1 |
| `language` | `/ravn language <code\|reset>` | `en`, `nb`, `es`, `reset` | Sets **your own** language for Ravn's replies. It affects no one else | — | 1 |
| `status` | `/ravn status` | — | Each provider's state (ok / not configured / circuit open), remaining quota where known, cache hit rate | — | 1 |
| `help` | `/ravn help [task]` | — | Help for all tasks available in this channel, or for one task | — | 1 |

## The `tlp` option (every lookup and submit task)

Every lookup and submit task takes an optional `tlp` option. It labels **your question**, not the answer. Example: `/ravn domain example.com tlp:amber`.

- **CLEAR or GREEN** (the default comes from `RAVN_DEFAULT_QUERY_TLP`, which defaults to `green`): every configured source may be asked.
- **AMBER, AMBER+STRICT or RED:**
  - Ravn only uses lookup sources that do not publish what they are asked.
  - `submit` tasks such as `url-scan` are refused.

  Use this for indicators from an ongoing investigation that must not reach the adversary.

**Results carry TLP too.** Each source's results have a TLP label ([providers.md](providers.md)), and every result is shown, TLP:RED included ([ADR-0006](adr/0006-open-access.md)). The embed footer shows the most restrictive label among the results with data, so you can see at a glance how far you may share the reply. [architecture.md §9](architecture.md#9-traffic-light-protocol-tlp) explains TLP in full.

## Example output (Discord)

The address below is a documentation example (RFC 5737). Real private and reserved addresses are rejected.

```
🟥 Malicious · 203.0.113[.]42
───────────────────────────────────────────────────────────────────────
AbuseIPDB · 🟥 Malicious   Confidence score 100 % · Reports 1254 · Last reported …
GreyNoise      Malicious scanner · tags: SSH bruteforcer
ipinfo         AS64500 ExampleNet · NL
Shodan         Ports 22, 80, 8080 · 2 known vulnerabilities
ThreatFox      botnet_cc · Mirai · confidence 75 %
OTX            Seen in 3 pulses
Tor exit       No
Cloud ranges   Not a cloud provider address
Local intel    Seen in feed partner-taxii (TLP:AMBER)
Not available  VirusTotal: not configured
───────────────────────────────────────────────────────────────────────
TLP:AMBER · ravn · 019a… (result ID)
[🌐 Show in my language]  [JSON]  [STIX]
```

- Every IoC is defanged, link previews are off and mentions are disabled.
- Links point only to the source's own web pages, never to the indicator.
- The verdict, labels and buttons are translated. The data from each source is shown as received.

## Language

```
/ravn language nb      → "Ravn replies to you in Norsk bokmål from now on." (only you see this)
/ravn language reset   → back to your Discord language, or the server default
```

Only English has text so far. Choosing `nb` or `es` is already possible; until those catalogs are translated, replies stay in English.
