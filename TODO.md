# TODO

Open and planned work for Ravn, in brief. The details live elsewhere:

- requirements and their status: [docs/requirements.md](docs/requirements.md)
- sources: [docs/providers.md](docs/providers.md)

Tick an item off in the same change that does it.

## Current scope: the API (ADR-0007)

The FastAPI service is the product ([ADR-0007](docs/adr/0007-api-first-scope.md), [ADR-0008](docs/adr/0008-remove-chat-interfaces.md)). Scope and API references are in [docs/project-description.md](docs/project-description.md).

- [ ] Microsoft MSRC provider: CVE detail, affected products and KBs, and lookup by KB number
- [ ] `kb` indicator type and a `kb` task
- [ ] Have I Been Pwned provider (paid key, TLP AMBER for personal data)
- [ ] CriminalIP provider
- [ ] Decide where the OpenAPI schema is published as a versioned contract

## Removed (ADR-0008)

- The Discord bot, the CLI, the MCP server and i18n are gone, with the GreyNoise, RDAP, crt.sh, CIRCL hashlookup, Tor-exit and cloud-range providers ([ADR-0008](docs/adr/0008-remove-chat-interfaces.md)).

## Missing from v0.1

- [ ] Long-running jobs; needed once submit tasks exist (FR-ENG-07)
- [ ] MISP: add events and sightings through submit tasks (FR-INT-05)
- [ ] MISP↔STIX conversion with misp-stix (FR-INT-07, [ADR-0005](docs/adr/0005-misp-over-rest.md))

## Not verified yet

- [ ] First CI run: Docker image build and GHCR push. The image has never been built locally
- [ ] VulnCheck KEV endpoint and response fields
- [ ] YARAify response shape
- [ ] OTX encoding of URL values
- [ ] Quotas and links marked TODO in [docs/providers.md](docs/providers.md)

## Intel ingest and search

Today the local store holds only what the configured feeds deliver, and it matches exact values only. Until the MISP work below starts, Ravn keeps its own SQLite store.

- [ ] Feed type for plain lists and CSV (abuse.ch exports, Feodo Tracker, Spamhaus DROP, …)
- [ ] CIDR indicators in the store, for netblock lists and partner ranges
- [ ] Keep TAXII context objects (actors, malware, relationships), so a hit can say "linked to X"
- [ ] Feed discovery: list a TAXII server's API roots and collections

### Later: MISP as the intel hub

This waits until the team knows MISP well enough to run it. The idea: MISP ingests and parses the feeds, and Ravn asks MISP. MISP already handles feed formats, correlation, warninglists and sightings.

- [ ] Set up MISP as the hub and record the decision in a new ADR
- [ ] MISP lookups: add warninglist hits (`/warninglists/checkValue`), sightings, the number of correlating events, and feed-cache search
- [ ] Incremental MISP API sync: a timestamp cursor instead of re-pulling `last: 30d` every time
- [ ] Perhaps: forward polled TAXII objects into MISP. Ravn would then write to MISP, so this needs its own ADR
- [ ] Alternatives: OpenCTI if partners mostly share over TAXII. ClickHouse only for high-volume data such as passive DNS or sensor logs. Redis only as a shared cache

## Phase 2: tasks

- [ ] `url-scan`: urlscan.io (private scan), urlquery.net
- [ ] `btc`: ransomwhe.re
- [ ] `ransomware`: Malpedia, ATT&CK, ThreatFox
- [ ] `news`: FreshRSS

## Phase 2: sources

- [ ] IP and domain: ipinfo `max`
- [ ] Passive DNS: CIRCL Passive DNS, mnemonic PassiveDNS
- [ ] URLs: urlquery.net, abuse.ch Hunting
- [ ] Malware: Malpedia, ransomwhe.re
- [ ] Vulnerabilities: CIRCL Vulnerability-Lookup, GitHub Advisory Database, Dependency-Track
- [ ] Other: FreshRSS

## Security and operations

- [ ] Audit log: an append-only record of who queried what, where and when
- [ ] Image vulnerability scan, SBOM and image signing in CI
- [ ] Remote syslog output
