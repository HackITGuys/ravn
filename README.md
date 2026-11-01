# Ravn

**HackITGuys' threat-intelligence enrichment bot.** Give Ravn an IP address, domain, URL, file hash, CVE or a block of text in chat. It asks a set of OSINT and commercial intelligence sources in parallel and replies with one combined, defanged answer.

> *Ravn* is Norwegian for raven. In Norse myth, Odin's ravens flew out over the world every day and came back to tell him what they had seen. Ravn does the same with indicators of compromise.

**Status:** v0.1. Implemented:

- the Discord bot, the REST API and the CLI
- the phase-1 sources
- STIX/TAXII/MISP support and TLP management
- i18n (English, with Norwegian Bokmål and Spanish catalogs prepared)

The MCP server and the phase-2 commands are next (see [Roadmap](#roadmap)). The image build runs in CI and has not been tested outside it yet.

---

## Why Ravn exists

- **One bot, many sources.** Analysts should not have to open twenty browser tabs to triage one indicator.
- **One engine, many front ends.** The same tasks run from Discord, a REST API, an MCP server for AI assistants, and a CLI.
- **Built to outlive its tools.** Ravn is mostly developed with AI coding assistants. Those tools could become unavailable, restricted or embargoed one day. If that happens, the project must still be easy for humans to read, build, run and extend.

## Design principles

1. **Maintainable without AI.**
   - Plain, conventional, strictly typed Python.
   - Every decision recorded as an ADR.
   - Dependencies locked with hashes.
   - Tests that never touch live APIs.
   - No LLM needed at runtime.
2. **Safe by default.**
   - Output is defanged and link previews are off.
   - Everything a source returns is treated as untrusted, and @mentions are never triggered.
   - Ravn never fetches user-supplied URLs itself.
3. **TLP and OPSEC aware.**
   - Every result carries a [Traffic Light Protocol](docs/architecture.md#9-traffic-light-protocol-tlp) label.
   - Each team has a TLP ceiling.
   - Sensitive queries are never sent to services that publish them.
4. **Configuration over code.** Enrichment tasks are YAML files. Adding a task that combines existing sources needs no Python.
5. **Open source.** Ravn is MIT-licensed. It uses open-source or free-to-use libraries, and every chat platform on the roadmap can be self-hosted or has a free tier.

## Features (v1)

- **Discord bot:**
  - `/ravn <task>` slash commands.
  - A right-click "Ravn: extract & enrich" action on any message.
- **IoC handling:**
  - Recognises and refangs IPv4/IPv6 addresses, domains, URLs, MD5/SHA1/SHA256/SHA512 hashes, email addresses, CVE IDs, ASNs, Bitcoin addresses and ATT&CK IDs.
  - Rejects private and reserved addresses.
- **Enrichment:**
  - Sources are queried in parallel, each with its own timeout.
  - You get a summary verdict, one line per source and deep links.
  - If a source fails, the answer is partial and says which sources failed.
- **Threat-intel formats:**
  - STIX 2.1 import and export.
  - TAXII 2.1 feed polling.
  - MISP search, import and export.
  - A local intel store that every lookup checks first.
- **Access control:** team-level toolsets. Everyone in a configured Discord server or channel gets that team's tasks.
- **TLP management:** source labels, a ceiling per team, query OPSEC, and TLP markings on exports.
- **i18n:**
  - Every text Ravn writes is translatable, and each user can pick their own language.
  - English ships first; Norwegian Bokmål and Spanish catalogs are prepared.
- **Operations:**
  - RFC 5424 log levels 0–7, default NOTICE, with JSONL log files.
  - `/healthz` and `/readyz` endpoints.
  - Optional Prometheus metrics.

## Commands (summary)

| Command | What it does |
|---|---|
| `/ravn ip <address>` | Reputation, network owner, open services, Tor/cloud context for an IP |
| `/ravn domain <domain>` | Registration (RDAP), certificates, reputation, passive DNS |
| `/ravn url <url>` | Reputation and existing scan reports for a URL |
| `/ravn url-scan <url>` | Submit a URL for a new (private) scan *(phase 2)* |
| `/ravn hash <hash>` | Malware reports, known-good check, YARA matches |
| `/ravn cve <id>` | CVSS, EPSS, KEV status, exploit intel, and which of our projects are affected |
| `/ravn email <address>` | Breach exposure (restricted) *(phase 2)* |
| `/ravn attack <id or name>` | MITRE ATT&CK technique, tactic, group or software |
| `/ravn btc <address>` | Ransomware payment address check *(phase 2)* |
| `/ravn ransomware <name>` | Ransomware family or group *(phase 2)* |
| `/ravn news <keyword>` | Recent articles from our news aggregator *(phase 2)* |
| `/ravn misp <value>` | Search our MISP instance |
| `/ravn extract <text>` | Pull all IoCs out of a text and enrich them |
| `/ravn export`, `import`, `feeds` | STIX/MISP export and import; feed status |
| `/ravn language`, `status`, `help` | Personal language, source health and quotas, help |

The full catalogue, including the sources behind each task and how TLP applies, is in [docs/commands.md](docs/commands.md).

## Running Ravn

Ravn ships as one multi-arch (amd64/arm64) Docker image, built by GitHub Actions and published to GitHub Container Registry.

```sh
docker run -d --name ravn \
  -e RAVN_DISCORD_TOKEN=... \
  -e RAVN_ABUSECH_AUTH_KEY=... \
  -v ravn-data:/data \
  -v ./config:/config:ro \
  -p 8080:8080 \
  ghcr.io/hackitguys/ravn:latest
```

- `/data` holds the SQLite cache, the intel store, user preferences and log files.
- `/config` holds `teams.yaml` (who may use which tasks) and `feeds.yaml` (TAXII/MISP feeds). Examples are in [config/](config/).
- Port 8080 serves the REST API, MCP and the health endpoints. The Discord connection is outbound only.

## Configuration

All settings are `RAVN_*` environment variables. Each one can also be supplied as a Docker secret file in `/run/secrets/`.

| Setting | Default | Purpose |
|---|---|---|
| `RAVN_DISCORD_TOKEN` | — | Discord bot token |
| `RAVN_<PROVIDER>_API_KEY` | — | Credentials for a source. A source without its credentials is disabled automatically |
| `RAVN_DEFAULT_LOCALE` | `en` | Language used when a user has not chosen one |
| `RAVN_LOG_LEVEL` | `NOTICE` | 0–7 or a name (`EMERGENCY` … `DEBUG`) |
| `RAVN_LOG_FILE` | — | Path to a rotating JSONL log file |
| `RAVN_METRICS_ENABLED` | `false` | Expose Prometheus `/metrics` |

The full reference, including the YAML schemas, is in [docs/configuration.md](docs/configuration.md). A starting template is in [.env.example](.env.example).

## Tech stack

| Area | Choice |
|---|---|
| Language | Python 3.14, managed with **uv** (`uv.lock` committed) |
| API / config / CLI | FastAPI · Pydantic + pydantic-settings · Click |
| Chat | discord.py (v1). Later: slack-bolt, Teams SDK for Python, a Mattermost client, mautrix-python |
| HTTP / quotas | httpx · aiolimiter |
| Threat-intel formats | stix2 · taxii2-client · MISP REST API (httpx) |
| AI integration | Official MCP Python SDK *(planned for v1.x)* |
| i18n | Babel / gettext |
| Quality | ruff · mypy (strict) · pytest · respx |
| Image | `python:3.14-alpine`, pinned by digest, non-root |

## Documentation

| Document | Contents |
|---|---|
| [docs/requirements.md](docs/requirements.md) | Numbered functional and non-functional requirements with acceptance criteria |
| [docs/architecture.md](docs/architecture.md) | Components, data model, TLP, security model, logging |
| [docs/providers.md](docs/providers.md) | Every intelligence source: capabilities, auth, cost, rate limits, TLP, phase |
| [docs/platform.md](docs/platform.md) | Chat platform integrations, current and planned |
| [docs/commands.md](docs/commands.md) | Task catalogue and example output |
| [docs/configuration.md](docs/configuration.md) | Environment variables, secrets, `teams.yaml`, `feeds.yaml`, task files |
| [docs/i18n-glossary.md](docs/i18n-glossary.md) | Terms that must not be translated, and preferred translations |
| [docs/adr/](docs/adr/) | Architecture decision records |
| [CLAUDE.md](CLAUDE.md) | Conventions for contributors and AI assistants |

## Roadmap

- **v1:**
  - Discord, the REST API, the CLI, and the phase-1 sources in [providers.md](docs/providers.md).
  - STIX/TAXII/MISP support and TLP management.
  - English text, with Norwegian Bokmål and Spanish catalogs prepared.
- **v1.x:**
  - MCP server, phase-2 sources, submit tasks (URL scans, MISP/ThreatFox submissions).
  - Norwegian Bokmål and Spanish translations.
- **Later:** Slack, Mattermost, Microsoft Teams. See [platform.md](docs/platform.md).

### TODO

- [ ] Matrix integration (mautrix-python)
- [ ] Per-user roles on top of team-level access
- [ ] Audit log (append-only record of who queried what, where and when)
- [ ] Image vulnerability scan, SBOM and image signing in CI
- [ ] Remote syslog output

## Contributing

Read [CLAUDE.md](CLAUDE.md) first: it is written for human contributors as much as for AI assistants. The repository also ships Claude Code helpers in [.claude/](.claude/):

- **Agents:**
  - `vulnerability-investigator`: security review of code and design
  - `translator`: i18n catalogs and text translation
  - `docs-keeper`: keeps the docs in sync with the code
  - `test-engineer`: fixture-based tests
- **Skills:**
  - `add-provider`: adds a new intelligence source end to end
  - `add-task`: adds a new enrichment task

None of these helpers are needed to work on the project. Every procedure they follow is also written down in the docs.

## License

[MIT](LICENSE) © 2026 HackITGuys
