# TODO

Open and planned work for Ravn, in brief. The details live elsewhere:

- requirements and their status: [docs/requirements.md](docs/requirements.md)
- sources: [docs/providers.md](docs/providers.md)
- chat platforms: [docs/platform.md](docs/platform.md)

Tick an item off in the same change that does it.

## Missing from v0.1

- [ ] MCP server: one tool per task, `/mcp` over HTTP and `ravn mcp --stdio` (FR-IF-04)
- [ ] Post `extract` and long-job results in a thread (FR-OUT-05)
- [ ] Long-running jobs; needed once submit tasks exist (FR-ENG-07)
- [ ] MISP: add events and sightings through submit tasks (FR-INT-05)
- [ ] MISP↔STIX conversion with misp-stix (FR-INT-07, [ADR-0005](docs/adr/0005-misp-over-rest.md))

## Not verified yet

- [ ] First CI run: Docker image build and GHCR push. The image has never been built locally
- [ ] Discord bot on a real server. It has not run with a token yet
- [ ] VulnCheck KEV endpoint and response fields
- [ ] YARAify response shape
- [ ] OTX encoding of URL values
- [ ] A stable Azure Service Tags URL for the cloud ranges dataset
- [ ] Quotas and links marked TODO in [docs/providers.md](docs/providers.md)

## Intel ingest and search

Today the local store holds only what the configured feeds deliver, and it matches exact values only. Until the MISP work below starts, Ravn keeps its own SQLite store.

- [ ] Feed type for plain lists and CSV (abuse.ch exports, Feodo Tracker, Spamhaus DROP, …)
- [ ] CIDR indicators in the store, for netblock lists and partner ranges
- [ ] Keep TAXII context objects (actors, malware, relationships), so a hit can say "linked to X"
- [ ] `ravn feeds discover <url>`: list a TAXII server's API roots and collections

### Later: MISP as the intel hub

This waits until the team knows MISP well enough to run it. The idea: MISP ingests and parses the feeds, and Ravn asks MISP. MISP already handles feed formats, correlation, warninglists and sightings.

- [ ] Set up MISP as the hub and record the decision in a new ADR
- [ ] MISP lookups: add warninglist hits (`/warninglists/checkValue`), sightings, the number of correlating events, and feed-cache search
- [ ] Incremental MISP API sync: a timestamp cursor instead of re-pulling `last: 30d` every time
- [ ] Perhaps: forward polled TAXII objects into MISP. Ravn would then write to MISP, so this needs its own ADR
- [ ] Alternatives: OpenCTI if partners mostly share over TAXII. ClickHouse only for high-volume data such as passive DNS or sensor logs. Redis only as a shared cache

## Phase 2: commands

- [ ] `url-scan`: urlscan.io (private scan), urlquery.net
- [ ] `email`: Have I Been Pwned
- [ ] `btc`: ransomwhe.re
- [ ] `ransomware`: Malpedia, ATT&CK, ThreatFox
- [ ] `news`: FreshRSS

## Phase 2: sources

- [ ] IP and domain: CriminalIP, c99.nl, ipinfo `max`
- [ ] Passive DNS: CIRCL Passive DNS, mnemonic PassiveDNS
- [ ] URLs: urlquery.net, abuse.ch Hunting
- [ ] Malware: Malpedia, ransomwhe.re
- [ ] Vulnerabilities: CIRCL Vulnerability-Lookup, GitHub Advisory Database, Dependency-Track
- [ ] Other: Have I Been Pwned, FreshRSS

## Chat platforms

- [ ] Slack, Mattermost and Microsoft Teams
- [ ] Matrix: decide how to handle the crypto store for end-to-end encrypted rooms first

## Translations

- [ ] Norwegian Bokmål (`nb`)
- [ ] Spanish (`es`)

## Security and operations

- [ ] Audit log: an append-only record of who queried what, where and when
- [ ] Image vulnerability scan, SBOM and image signing in CI
- [ ] Remote syslog output
