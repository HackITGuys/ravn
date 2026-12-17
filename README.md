# Ravn

**HackITGuys' threat-intelligence API core.** Send Ravn an IP address (or a CIDR block or
range), a domain, a URL, a file hash, a CVE or a Microsoft KB number. It recognises the
indicator, stores the result and answers over HTTP. A block of text goes to a task instead:
Ravn answers with an id and processes every indicator in it in the background.

The intelligence sources, feed ingestion and alerting live in **bot applications**, not in
Ravn: every call may register a `callback_url`, Ravn converts that registration into a shared
secret, and POSTs the signed result to the bot when the work is done
([ADR-0022](docs/adr/0022-remove-providers-feeds-subscribers.md), [docs/bots.md](docs/bots.md)).

> *Ravn* is Norwegian for raven. In Norse myth, Odin's ravens flew out over the world every day
> and came back to tell him what they had seen. Ravn does the same with indicators of
> compromise — the bots are the ravens' wings.

**Status:** v0.2. Implemented:

- the FastAPI service: five lookup functions plus asynchronous tasks, over one HTTP API
- an MCP endpoint on the same app, with one tool per lookup function, for assistants
- signed per-call callbacks (callback URL → shared secret) for bot applications
- API token management: a managed admin secret generates and revokes bearer tokens
  ([ADR-0023](docs/adr/0023-api-token-management.md), [docs/api-tokens.md](docs/api-tokens.md))

Ravn has one surface with two front ends: the HTTP API and an MCP endpoint
([ADR-0012](docs/adr/0012-mcp-streamable-http.md)). It has no chat bot and no CLI, and it
writes its own text in English only ([ADR-0008](docs/adr/0008-remove-chat-interfaces.md)).
Scope is in [docs/project-description.md](docs/project-description.md); the endpoints in
[docs/commands.md](docs/commands.md).

---

## Why Ravn exists

- **One API, many callers.** Scripts, playbooks, bots and AI assistants all ask the same
  functions over HTTP.
- **One stable core, many bots.** Sources and sinks change constantly; the API core does not.
  A bot is a small program with its own credentials, not a patch to this repository.
- **Built to outlive its tools.** Ravn is mostly developed with AI coding assistants. Those
  tools could become unavailable, restricted or embargoed one day. If that happens, the
  project must still be easy for humans to read, build, run and extend.

## Design principles

1. **Maintainable without AI.**

   - Plain, conventional, strictly typed Python.
   - Every decision recorded as an ADR.
   - Dependencies locked with hashes and identified by PURL; images consumed by digest
     ([ADR-0021](docs/adr/0021-purl-libraries-digest-images.md)).
   - Tests that never touch live APIs.
   - No LLM needed at runtime.
2. **Safe by default.**

   - Everything a caller or a bot sends is treated as untrusted: validated, escaped and
     length-limited.
   - Ravn never fetches a caller-supplied URL; the only outbound calls are the signed
     deliveries to registered callback URLs, https only, no redirects.
3. **Configuration over code.** Lookup functions are YAML files. Adding one needs no Python.
4. **Open source.** Ravn is MIT-licensed, and every library it depends on is open source or
   free to use.

## Features

- **One API:**

  - `GET /v1/lookups` lists the functions and what each accepts.
  - `POST /v1/lookup/{function}` recognises one indicator (or a CIDR block / range) and returns
    the result synchronously; repeat questions about the same value are answered from the
    per-indicator lookup cache (ADR-0025).
  - `POST /v1/tasks` takes a block of text, answers `202` with a UUIDv4 straight away and
    dispatches every indicator in it (up to `RAVN_TASK_MAX_IOCS`) asynchronously — different
    lookup functions in parallel, same-type lookups serialized. Every task and every
    indicator inside it carries its own UUIDv4.
  - `GET /v1/tasks?state=open|all|queued|running|finished|failed` lists tasks,
    `GET /v1/tasks/{id}` returns one with per-indicator state, and
    `GET /v1/tasks/{id}/events?after=&wait=` replays its event log.
  - `POST/GET/DELETE /v1/tokens` manage API tokens with the admin secret (below).
- **IoC handling:**

  - Recognises and refangs IPv4/IPv6 addresses, domains, URLs, MD5/SHA1/SHA256/SHA512 hashes,
    email addresses, CVE IDs, Microsoft KB numbers, ASNs, Bitcoin addresses, phone numbers and
    ATT&CK IDs.
  - Rejects private and reserved addresses.
  - `/lookup/ip` also takes a CIDR block or an `a-b` range and expands it to at most
    `RAVN_CIDR_MAX_ADDRESSES` addresses (default 16).
- **Fire-and-forget signed callbacks for bots (ADR-0022, ADR-0025):**

  - Every call accepts an optional `callback_url` (https only). Bots use the REST API over TCP,
    never WebSockets.
  - Ravn converts the registration into a shared secret —
    `HMAC-SHA256(RAVN_CALLBACK_MASTER_SECRET, "<url>|<call id>")` — returned once as
    `callback_secret`; only its SHA-256 is stored.
  - A task POSTs one signed delivery per finished target (piece by piece) and a final one with
    the whole task document; a lookup POSTs its response envelope. Headers:
    `X-Ravn-Timestamp` and `X-Ravn-Signature: v1=<HMAC(secret, "<ts>.<body>")>`; bots verify
    before reading. One retry; a failed delivery never fails the task.
  - The contract, with a reference verifier, is in [docs/bots.md](docs/bots.md). Signed bot
    tokens and unique webhook URLs are planned in [PLAN-TOKENIZATION.md](PLAN-TOKENIZATION.md).
- **API tokens (ADR-0023):**

  - `RAVN_ADMIN_SECRET` (a managed secret: env or `/run/secrets/ravn_admin_secret`) is the
    bearer credential on `/v1/tokens`.
  - `POST /v1/tokens {"description": "slack-bot"}` creates an **access key** (`ravn_ak_…`) and a
    **token** (`ravn_tok_…`, shown once, stored only as SHA-256) — the token is the bearer
    credential for every `/v1` and `/mcp` call.
  - `GET /v1/tokens` lists access keys with descriptions and timestamps; `DELETE
    /v1/tokens/{access_key}` revokes immediately. The plan is in
    [docs/api-tokens.md](docs/api-tokens.md).
  - `RAVN_API_TOKEN` remains as a bootstrap bearer token.
- **MCP, on the same app:** `/mcp` speaks MCP over Streamable HTTP behind the same bearer token,
  with one tool per lookup function (`lookup_ip`, `lookup_domain`, `lookup_url`, `lookup_hash`,
  `lookup_vulnerability`) ([ADR-0012](docs/adr/0012-mcp-streamable-http.md)).
- **Open to the whole team:** a valid token is the only gate. Anyone who holds one can run every
  function, start every task and read every result
  ([ADR-0006](docs/adr/0006-open-access.md), amended by [ADR-0024](docs/adr/0024-drop-tlp.md)).
- **Operations:**

  - RFC 5424 log levels 0–7, default NOTICE, with JSONL log files.
  - `/healthz`, `/readyz` and `/health` endpoints.
  - Optional Prometheus metrics on `/metrics`.
  - The task event log lives in Redis when `RAVN_REDIS_URL` is set, else in SQLite
    ([ADR-0015](docs/adr/0015-redis-event-log.md)).

## Functions and endpoints

A lookup function is one YAML file in `lookups/`. Five ship today:

| Function | Endpoint | What it accepts |

|---|---|---|

| `ip` | `POST /v1/lookup/ip` | An address, a CIDR block or a range |

| `domain` | `POST /v1/lookup/domain` | A domain |

| `url` | `POST /v1/lookup/url` | A URL |

| `hash` | `POST /v1/lookup/hash` | A file hash |

| `vulnerability` | `POST /v1/lookup/vulnerability` | A CVE, or a Microsoft KB number |

The full endpoint catalogue with example payloads is in [docs/commands.md](docs/commands.md).
`GET /v1/lookups` is how a client discovers the current names.

## Running Ravn

Ravn ships as one multi-arch (amd64/arm64) Docker image, built by GitHub Actions and published
to GitHub Container Registry. The entrypoint is the server itself, so there is no subcommand:
`docker run <image> --check` runs the config check inside the container.

```sh
# copy env.example to .env and set RAVN_API_TOKEN, RAVN_ADMIN_SECRET, RAVN_CALLBACK_MASTER_SECRET, then:
docker compose up -d            # published image + a bundled Redis (compose.yaml)
docker compose up -d --build    # or build the image from the Dockerfile first
```

or with plain docker, **by digest** (ADR-0021):

```sh
docker run -d --name ravn --read-only --tmpfs /tmp \
  --env-file .env \
  -e RAVN_REDIS_URL=redis://your-redis:6379/0 \
  -v ravn-data:/data \
  -p 8080:8080 \
  ghcr.io/hackitguys/ravn@sha256:<digest>
```

- `/data` holds the SQLite database (results, tasks, API tokens) and log files. With
  `RAVN_REDIS_URL` set, the task event log lives in Redis ([ADR-0015](docs/adr/0015-redis-event-log.md));
  `compose.yaml` wires the bundled Redis for you.
- Port 8080 serves the API, the health endpoints and the MCP endpoint at `/mcp`.
- Image tags: `latest` (main), `X.Y.Z` / `X.Y` (releases), `sha-<short>` (a commit); production
  uses the digest. Details in [docs/configuration.md#the-image](docs/configuration.md#the-image).

To validate a configuration without starting anything:

```sh
uv run ravn --check        # from a checkout
```

That checks the environment variables and the lookup files, warns about unset secrets, then
exits. CI runs the same command. `python -m ravn` is equivalent to `ravn`.

## Building the image

- **CI** (`.github/workflows/build.yml`) builds `linux/amd64` + `linux/arm64` on pushes to
  `main` and tags, pushes to GHCR, attaches an SBOM (every component named by its
  `pkg:pypi/…` PURL, ADR-0021) and provenance attestation, scans the pushed image with grype
  (fails on HIGH/CRITICAL) and signs it keyless with cosign.
- **Locally:** `scripts/build-image.sh` (single-arch `--load` by default,
  `--platform linux/amd64,linux/arm64 --push` for a multi-arch push), or
  `docker compose up --build`, which builds the same Dockerfile.
- The build installs only locked wheels from `uv.lock`, then installs Ravn itself
  non-editable. The runtime stage is `python:3.14-alpine`, non-root, with a `/healthz`
  healthcheck.

## Configuration

All settings are `RAVN_*` environment variables. Each one can also be supplied as a Docker
secret file in `/run/secrets/`. Settings for a removed feature are ignored, so an older
deployment file still starts.

| Setting | Default | Purpose |

|---|---|---|

| `RAVN_DATA_DIR` | `/data` | Where the database and logs live |

| `RAVN_API_TOKEN` | — | Bootstrap bearer token. Unset, only generated tokens authenticate |

| `RAVN_ADMIN_SECRET` | — | Managed admin secret for `POST/GET/DELETE /v1/tokens` |

| `RAVN_CALLBACK_MASTER_SECRET` | — | Managed secret the per-call callback shared secrets are derived from |

| `RAVN_REDIS_URL` | — | Redis for the task event log. Unset, the SQLite table is used |

| `RAVN_TASK_MAX_IOCS` | `20` | Indicators one `POST /v1/tasks` handles; the rest are counted as skipped |

| `RAVN_CIDR_MAX_ADDRESSES` | `16` | Max addresses an `ip` lookup expands a CIDR/range to |

| `RAVN_LOG_LEVEL` | `NOTICE` | 0–7 or a name (`EMERGENCY` … `DEBUG`) |

| `RAVN_LOG_FILE` | — | Path to a rotating JSONL log file |

| `RAVN_METRICS_ENABLED` | `false` | Expose Prometheus `/metrics` |

The full reference, including the lookup-file schema, is in
[docs/configuration.md](docs/configuration.md). A starting template is in
[env.example](env.example). Bot applications and the callback contract are in
[docs/bots.md](docs/bots.md); API token management in [docs/api-tokens.md](docs/api-tokens.md).

## Tech stack

| Area | Choice |

|---|---|

| Language | Python 3.14, managed with **uv** (`uv.lock` committed; every library named by PURL in the image SBOM) |

| API / config | FastAPI · Pydantic + pydantic-settings · uvicorn |

| MCP | the official `mcp` Python SDK (Streamable HTTP) |

| HTTP | httpx (signed callback deliveries) |

| State | SQLite · Redis (optional: the task event log) |

| Quality | ruff · mypy (strict) · pytest · respx |

| Image | `python:3.14-alpine`, non-root; consumed by digest (ADR-0021) |

## Documentation

| Document | Contents |

|---|---|

| [docs/project-description.md](docs/project-description.md) | Current scope: the API core and the bot model |

| [docs/requirements.md](docs/requirements.md) | Numbered functional and non-functional requirements with acceptance criteria |

| [docs/architecture.md](docs/architecture.md) | Components, data model, security model, logging |

| [docs/bots.md](docs/bots.md) | The bot contract: callbacks, shared secrets, signatures |

| [docs/api-tokens.md](docs/api-tokens.md) | API token management plan (ADR-0023) |

| [docs/commands.md](docs/commands.md) | Endpoint catalogue, with example payloads |

| [docs/configuration.md](docs/configuration.md) | Environment variables, secrets, lookup files and the image |

| [docs/adr/](docs/adr/) | Architecture decision records |

| [TODO.md](TODO.md) | Missing and planned work, in brief |

| [CLAUDE.md](CLAUDE.md) | Conventions for contributors and AI assistants |

## Roadmap

- **v0.2 (current):** the API core, signed callbacks, token management.
- **Next:** bots for enrichment (the sources that left with ADR-0022), a WebSocket stream of task
  events, token expiry, and the audit log.

Open and planned work, in brief, is tracked in [TODO.md](TODO.md).

## Contributing

Read [CLAUDE.md](CLAUDE.md) first: it is written for human contributors as much as for AI
assistants. The repository also ships a Claude Code helper in [.claude/](.claude/):

- **Skill:** `add-lookup`: adds a new lookup function (YAML + docs + tests)

None of these helpers are needed to work on the project. Every procedure they follow is also
written down in the docs.

## License

[MIT](LICENSE) © 2026 HackITGuys
