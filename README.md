# Ravn

**HackITGuys' threat-intelligence enrichment API.** Send Ravn an IP address, domain, URL, file hash, CVE or a block of text. It asks a set of OSINT and commercial intelligence sources in parallel and returns one combined answer over HTTP.

> *Ravn* is Norwegian for raven. In Norse myth, Odin's ravens flew out over the world every day and came back to tell him what they had seen. Ravn does the same with indicators of compromise.

**Status:** v0.1. Implemented:

- the FastAPI service: eight lookup tasks over one HTTP API
- the phase-1 sources
- STIX/TAXII/MISP support and TLP management

Ravn has one interface, the HTTP API. It has no chat bot, no CLI and no MCP server, and it writes its own text in English only ([ADR-0008](docs/adr/0008-remove-chat-interfaces.md)). Scope and API references are in [docs/project-description.md](docs/project-description.md). The image build runs in CI and has not been tested outside it yet.

---

## Why Ravn exists

- **One API, many sources.** Analysts should not have to open twenty browser tabs to triage one indicator.
- **One engine, many callers.** The same tasks answer scripts, playbooks and AI assistants over HTTP.
- **Built to outlive its tools.** Ravn is mostly developed with AI coding assistants. Those tools could become unavailable, restricted or embargoed one day. If that happens, the project must still be easy for humans to read, build, run and extend.

## Design principles

1. **Maintainable without AI.**
   - Plain, conventional, strictly typed Python.
   - Every decision recorded as an ADR.
   - Dependencies locked with hashes.
   - Tests that never touch live APIs.
   - No LLM needed at runtime.
2. **Safe by default.**
   - Everything a source returns is treated as untrusted: escaped and length-limited.
   - Ravn never fetches a user-supplied URL itself.
3. **TLP and OPSEC aware.**
   - Every result carries a [Traffic Light Protocol](docs/architecture.md#9-traffic-light-protocol-tlp) label, so analysts know how far they may share it.
   - Sensitive queries are never sent to services that publish them.
4. **Configuration over code.** Enrichment tasks are YAML files. Adding a task that combines existing sources needs no Python.
5. **Open source.** Ravn is MIT-licensed, and every library it depends on is open source or free to use ([ADR-0003](docs/adr/0003-sdk-policy.md)).

## Features (v1)

- **One API:**
  - `GET /v1/tasks` lists the tasks, their kind and what each one accepts.
  - `GET /v1/tasks/{task}` returns one task's definition, as declared in its YAML file.
  - `POST /v1/tasks/{task}` runs one task against one indicator.
  - `POST /v1/extract` pulls every IoC out of a text (up to `RAVN_EXTRACT_MAX_IOCS`) and enriches each one.
  - `GET /v1/results/{id}/{fmt}` returns a stored result as STIX or MISP.
  - Bearer token on every `/v1` call ([ADR-0006](docs/adr/0006-open-access.md)).
- **IoC handling:**
  - Recognises and refangs IPv4/IPv6 addresses, domains, URLs, MD5/SHA1/SHA256/SHA512 hashes, email addresses, CVE IDs, ASNs, Bitcoin addresses and ATT&CK IDs.
  - Rejects private and reserved addresses.
- **Enrichment:**
  - Sources are queried in parallel, each with its own timeout.
  - You get a summary verdict, one entry per source and links to the provider's own web UI.
  - If a source fails, the answer is partial and says which sources failed.
- **Threat-intel formats:**
  - STIX 2.1 import and export.
  - TAXII 2.1 feed polling.
  - MISP search, import and export.
  - A local intel store that every lookup checks first.
- **Open to the whole team:** the API token is the only gate. Anyone who holds it can run every task and read every result, TLP:RED included ([ADR-0006](docs/adr/0006-open-access.md)).
- **TLP management:** every result is labelled with its TLP, queries can be labelled for OPSEC, and exports carry TLP markings.
- **Operations:**
  - RFC 5424 log levels 0–7, default NOTICE, with JSONL log files.
  - `/healthz` and `/readyz` endpoints.
  - `/providers` (token) lists every source with its state, limits, circuit breaker and last call.
  - `/health` (open) returns status, version, uptime, database state and a TCP reachability check of every source endpoint (`RAVN_HEALTH_CHECK_INTERVAL`, default `5m`). It carries no provider configuration.
  - Optional Prometheus metrics on `/metrics`.

## Tasks and endpoints

Every task is a YAML file in `tasks/`. There are eight, and each is a lookup.

| Task | Endpoint | What it answers |
|---|---|---|
| `attack` | `POST /v1/tasks/attack` | MITRE ATT&CK technique, tactic, group or software |
| `c99` | `POST /v1/tasks/c99` | c99.nl: subdomains, WHOIS, WAF, reverse IP, Tor, reputation and phone lookups |
| `cve` | `POST /v1/tasks/cve` | CVSS, EPSS, KEV status and exploit intel for a CVE |
| `domain` | `POST /v1/tasks/domain` | Reputation, scan reports and prior sightings for a domain |
| `hash` | `POST /v1/tasks/hash` | Malware reports and YARA matches for a file hash |
| `ip` | `POST /v1/tasks/ip` | Reputation, network owner, open services and abuse reports for an IP |
| `misp` | `POST /v1/tasks/misp` | Search our MISP instance |
| `url` | `POST /v1/tasks/url` | Reputation and existing scan reports for a URL |

The full catalogue, including the sources behind each task and how TLP applies, is in [docs/commands.md](docs/commands.md). The endpoints above run a task; `GET /v1/tasks/{task}` returns the same task's definition instead.

## Running Ravn

Ravn ships as one multi-arch (amd64/arm64) Docker image, built by GitHub Actions and published to GitHub Container Registry. The entrypoint is the server itself, so there is no subcommand.

```sh
docker run -d --name ravn \
  -e RAVN_API_TOKEN=... \
  -e RAVN_ABUSECH_AUTH_KEY=... \
  -v ravn-data:/data \
  -v ./config:/config:ro \
  -p 8080:8080 \
  ghcr.io/hackitguys/ravn:latest
```

- `/data` holds the SQLite cache, the intel store and log files.
- `/config` holds `feeds.yaml` (TAXII/MISP feeds). An example is in [config/](config/).
- Port 8080 serves the API and the health endpoints. All provider and feed traffic is outbound.

To validate a configuration without starting anything:

```sh
uv run ravn --check
```

That checks the environment variables, the task files and `feeds.yaml`, then exits. CI runs the same command. `python -m ravn` is equivalent to `ravn`.

## Configuration

All settings are `RAVN_*` environment variables. Each one can also be supplied as a Docker secret file in `/run/secrets/`. Settings for a removed feature are ignored, so an older deployment file still starts ([ADR-0008](docs/adr/0008-remove-chat-interfaces.md)).

| Setting | Default | Purpose |
|---|---|---|
| `RAVN_API_TOKEN` | — | Bearer token for the API. Unset, every `/v1` call is refused |
| `RAVN_<PROVIDER>_API_KEY` | — | Credentials for a source. A source without its credentials is disabled automatically |
| `RAVN_LOG_LEVEL` | `NOTICE` | 0–7 or a name (`EMERGENCY` … `DEBUG`) |
| `RAVN_LOG_FILE` | — | Path to a rotating JSONL log file |
| `RAVN_METRICS_ENABLED` | `false` | Expose Prometheus `/metrics` |

The full reference, including the YAML schemas, is in [docs/configuration.md](docs/configuration.md). A starting template is in [env.example](env.example).

## Tech stack

| Area | Choice |
|---|---|
| Language | Python 3.14, managed with **uv** (`uv.lock` committed) |
| API / config | FastAPI · Pydantic + pydantic-settings · uvicorn |
| HTTP / quotas | httpx · aiolimiter |
| Threat-intel formats | stix2 · taxii2-client · MISP REST API (httpx) |
| Quality | ruff · mypy (strict) · pytest · respx |
| Image | `python:3.14-alpine`, non-root |

## Documentation

| Document | Contents |
|---|---|
| [docs/project-description.md](docs/project-description.md) | Current scope: the API as the product, the service catalogue with public API references, Microsoft CVE and KB lookups |
| [docs/requirements.md](docs/requirements.md) | Numbered functional and non-functional requirements with acceptance criteria |
| [docs/architecture.md](docs/architecture.md) | Components, data model, TLP, security model, logging |
| [docs/providers.md](docs/providers.md) | Every intelligence source: capabilities, auth, cost, rate limits, TLP, phase |
| [docs/commands.md](docs/commands.md) | Task catalogue and example output |
| [docs/configuration.md](docs/configuration.md) | Environment variables, secrets, `feeds.yaml`, task files |
| [docs/adr/](docs/adr/) | Architecture decision records |
| [TODO.md](TODO.md) | Missing and planned work, in brief |
| [CLAUDE.md](CLAUDE.md) | Conventions for contributors and AI assistants |

## Roadmap

- **v1:**
  - The REST API and the eight lookup tasks in [docs/commands.md](docs/commands.md), with the phase-1 sources from [providers.md](docs/providers.md).
  - STIX/TAXII/MISP support and TLP management.
- **v1.x:**
  - Phase-2 sources and submit tasks (URL scans, MISP/ThreatFox submissions).

Open and planned work, in brief, is tracked in [TODO.md](TODO.md).

## Contributing

Read [CLAUDE.md](CLAUDE.md) first: it is written for human contributors as much as for AI assistants. The repository also ships Claude Code helpers in [.claude/](.claude/):

- **Agents:**
  - `vulnerability-investigator`: security review of code and design
  - `docs-keeper`: keeps the docs in sync with the code
  - `test-engineer`: fixture-based tests
- **Skills:**
  - `add-provider`: adds a new intelligence source end to end
  - `add-task`: adds a new enrichment task

None of these helpers are needed to work on the project. Every procedure they follow is also written down in the docs.

## License

[MIT](LICENSE) © 2026 HackITGuys
