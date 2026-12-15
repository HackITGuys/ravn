# Ravn

**HackITGuys' threat-intelligence enrichment API.** Send Ravn an IP address (or a CIDR block or range), a domain, a URL, a file hash, a CVE or a Microsoft KB number. It asks a set of OSINT and commercial intelligence sources in parallel and returns one combined answer over HTTP. A block of text goes to a task instead: Ravn answers with an id and enriches every indicator in it in the background.

> *Ravn* is Norwegian for raven. In Norse myth, Odin's ravens flew out over the world every day and came back to tell him what they had seen. Ravn does the same with indicators of compromise.

**Status:** v0.1. Implemented:

- the FastAPI service: five lookup functions and one scan, plus asynchronous tasks, over one HTTP API
- an MCP endpoint on the same app, with one tool per lookup function, for assistants
- the phase-1 sources
- STIX/TAXII/MISP support and TLP management

Ravn has one surface with two front ends: the HTTP API and an MCP endpoint ([ADR-0012](docs/adr/0012-mcp-streamable-http.md)). It has no chat bot and no CLI, and it writes its own text in English only ([ADR-0008](docs/adr/0008-remove-chat-interfaces.md)). Scope and API references are in [docs/project-description.md](docs/project-description.md). The image build runs in CI and has not been tested outside it yet.

---

## Why Ravn exists

- **One API, many sources.** Analysts should not have to open twenty browser tabs to triage one indicator.
- **One engine, many callers.** The same functions answer scripts, playbooks and AI assistants over HTTP.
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
4. **Configuration over code.** Lookup functions are YAML files. Adding a function that combines existing sources needs no Python.
5. **Open source.** Ravn is MIT-licensed, and every library it depends on is open source or free to use ([ADR-0003](docs/adr/0003-sdk-policy.md)).

## Features (v1)

- **One API:**
  - `GET /v1/lookups` lists the functions, their kind and what each one accepts.
  - `GET /v1/lookup/{function}` returns one lookup function's definition, as declared in its YAML file. `GET /v1/scan/{function}` does the same for a scan.
  - `POST /v1/lookup/{function}` answers one question about one indicator, synchronously.
  - `POST /v1/scan/{function}` starts a scan task over the same lookup and may then submit the indicator for a new scan; it answers `202` with a UUIDv4 and the task appears in `GET /v1/tasks`.
  - `POST /v1/tasks` takes a block of text, answers `202` with a UUIDv4 at once and enriches every indicator in it (up to `RAVN_TASK_MAX_IOCS`) in the background. Every task and every indicator inside it carries its own UUIDv4.
  - `GET /v1/tasks?state=open|all|queued|running|finished|failed` lists tasks, `GET /v1/tasks/{id}` returns one with per-indicator state, and `GET /v1/tasks/{id}/events?after=&wait=` replays its event log.
  - `GET /v1/results/{id}/{fmt}` retrieves a stored result: `json` as the standard IOC response, `stix` or `misp` as an export.
  - Bearer token on every `/v1` call ([ADR-0006](docs/adr/0006-open-access.md)).
- **IoC handling:**
  - Recognises and refangs IPv4/IPv6 addresses, domains, URLs, MD5/SHA1/SHA256/SHA512 hashes, email addresses, CVE IDs, Microsoft KB numbers, ASNs, Bitcoin addresses, phone numbers and ATT&CK IDs.
  - Rejects private and reserved addresses.
  - `/lookup/ip` also takes a CIDR block or an `a-b` range and expands it to at most `RAVN_CIDR_MAX_ADDRESSES` addresses (default 16).
- **MCP, on the same app:** `/mcp` speaks MCP over Streamable HTTP behind the same bearer token, with one tool per lookup function (`lookup_ip`, `lookup_domain`, `lookup_url`, `lookup_hash`, `lookup_vulnerability`). A tool call runs the same engine and returns the standard IOC response ([ADR-0012](docs/adr/0012-mcp-streamable-http.md), [ADR-0013](docs/adr/0013-standard-ioc-response.md)).
- **One standard IOC response everywhere** (lookup, MCP tool, stored-result retrieval): a flat `entries` list with one object per (service, indicator), each carrying what was looked up, the result that service got, and — on failure — a standard `error` of `{code, type, message}` ([ADR-0013](docs/adr/0013-standard-ioc-response.md)).
- **Enrichment:**
  - Sources are queried in parallel, each with its own timeout.
  - You get a summary verdict per indicator, one entry per source, and links to the provider's own web UI.
  - If a source fails, the answer is partial and its entry says why, with the HTTP code when there was one.
- **Threat-intel formats:**
  - STIX 2.1 import and export.
  - TAXII 2.1 feed polling.
  - MISP search, import and export.
  - A local intel store that every lookup checks first.
- **Open to the whole team:** the API token is the only gate. Anyone who holds it can run every function, start every task and read every result, TLP:RED included ([ADR-0006](docs/adr/0006-open-access.md)).
- **TLP management:** every result is labelled with its TLP, queries can be labelled for OPSEC, and exports carry TLP markings.
- **Operations:**
  - RFC 5424 log levels 0–7, default NOTICE, with JSONL log files.
  - `/healthz` and `/readyz` endpoints.
  - `/providers` (token) lists every source with its state, limits, circuit breaker and last call.
  - `/health` (open) returns status, version, uptime, database state and a TCP reachability check of every source endpoint (`RAVN_HEALTH_CHECK_INTERVAL`, default `5m`). It carries no provider configuration.
  - Optional Prometheus metrics on `/metrics`.

## Functions and endpoints

A lookup function is one YAML file in `lookups/`. A scan is a second file with `kind: scan`, and it shares its name with the lookup whose sources it uses. Five lookups and one scan ship today.

| Function | Endpoint | What it answers |
|---|---|---|
| `ip` | `POST /v1/lookup/ip` | Reputation, network owner, open services and abuse reports for an address, a CIDR block or a range |
| `domain` | `POST /v1/lookup/domain` | Registration, subdomains, reputation and prior sightings for a domain |
| `url` | `POST /v1/lookup/url` | Reputation and existing scan reports for a URL |
| `hash` | `POST /v1/lookup/hash` | Malware reports and YARA matches for a file hash |
| `vulnerability` | `POST /v1/lookup/vulnerability` | CVSS, EPSS, KEV status and exploit intel for a CVE, or a Microsoft KB number |
| `url` (scan) | `POST /v1/scan/url` | The `url` lookup, then a new scan from urlscan.io and VirusTotal when no source has a report yet |

The full catalogue, including the sources behind each function and how TLP applies, is in [docs/commands.md](docs/commands.md). `GET /v1/lookups` is how a client discovers the current names, and `GET /v1/lookup/{function}` returns the definition behind the table.

A scan publishes the indicator to the vendor it asks, so it is refused with `403` for a query labelled TLP:AMBER or higher. `/lookup/url` never submits.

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

- `/data` holds the SQLite cache, the intel store and log files. Set `RAVN_REDIS_URL` to also cache whole lookup replies persistently in your Redis (one indicator, e.g. one MD5 hash, maps to its cached set of scans; valid replies 72 h, failed lookups 5 m — [ADR-0014](docs/adr/0014-redis-reply-cache.md)).
- `/config` holds `feeds.yaml` (TAXII/MISP feeds) and `subscribers.yaml` (sinks a finished task may be published to). Examples are in [config/](config/).
- Port 8080 serves the API, the health endpoints and the MCP endpoint at `/mcp`. All provider and feed traffic is outbound.

To validate a configuration without starting anything:

```sh
uv run ravn --check
```

That checks the environment variables, the lookup files, `subscribers.yaml` and `feeds.yaml`, then exits. CI runs the same command. `python -m ravn` is equivalent to `ravn`.

## Configuration

All settings are `RAVN_*` environment variables. Each one can also be supplied as a Docker secret file in `/run/secrets/`. Settings for a removed feature are ignored, so an older deployment file still starts ([ADR-0008](docs/adr/0008-remove-chat-interfaces.md)).

| Setting | Default | Purpose |
|---|---|---|
| `RAVN_API_TOKEN` | — | Bearer token for the API. Unset, every `/v1` call is refused |
| `RAVN_<PROVIDER>_API_KEY` | — | Credentials for a source. A source without its credentials is disabled automatically |
| `RAVN_TASK_MAX_IOCS` | `20` | Indicators one `POST /v1/tasks` handles; the rest are counted as skipped |
| `RAVN_LOOKUP_TIMEOUT_SECONDS` | `15` | Overall timeout for one lookup pass. A function's own `timeout_seconds` overrides it |
| `RAVN_LOG_LEVEL` | `NOTICE` | 0–7 or a name (`EMERGENCY` … `DEBUG`) |
| `RAVN_LOG_FILE` | — | Path to a rotating JSONL log file |
| `RAVN_METRICS_ENABLED` | `false` | Expose Prometheus `/metrics` |

The full reference, including the YAML schemas, is in [docs/configuration.md](docs/configuration.md). A starting template is in [env.example](env.example).

## Tech stack

| Area | Choice |
|---|---|
| Language | Python 3.14, managed with **uv** (`uv.lock` committed) |
| API / config | FastAPI · Pydantic + pydantic-settings · uvicorn |
| MCP | the official `mcp` Python SDK (Streamable HTTP) |
| HTTP / quotas | httpx · aiolimiter |
| State | SQLite · Redis (optional: persistent reply cache and task event log) |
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
| [docs/commands.md](docs/commands.md) | Lookup and scan catalogue, with example output |
| [docs/configuration.md](docs/configuration.md) | Environment variables, secrets and the configuration files |
| [docs/adr/](docs/adr/) | Architecture decision records |
| [TODO.md](TODO.md) | Missing and planned work, in brief |
| [CLAUDE.md](CLAUDE.md) | Conventions for contributors and AI assistants |

## Roadmap

- **v1:**
  - The REST API and the lookup and scan functions in [docs/commands.md](docs/commands.md), with the phase-1 sources from [providers.md](docs/providers.md).
  - STIX/TAXII/MISP support and TLP management.
- **v1.x:**
  - Phase-2 sources, and submissions beyond the URL scan (MISP and ThreatFox).

Open and planned work, in brief, is tracked in [TODO.md](TODO.md).

## Contributing

Read [CLAUDE.md](CLAUDE.md) first: it is written for human contributors as much as for AI assistants. The repository also ships Claude Code helpers in [.claude/](.claude/):

- **Agents:**
  - `vulnerability-investigator`: security review of code and design
  - `docs-keeper`: keeps the docs in sync with the code
  - `test-engineer`: fixture-based tests
- **Skills:**
  - `add-provider`: adds a new intelligence source end to end
  - `add-lookup`: adds a new lookup function, or the scan that shares its name

None of these helpers are needed to work on the project. Every procedure they follow is also written down in the docs.

## License

[MIT](LICENSE) © 2026 HackITGuys
