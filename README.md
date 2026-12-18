# Ravn

**HackITGuys' threat-intelligence API core.** Send Ravn an indicator — an IP address (or CIDR
block/range), a domain, a URL, a file hash, a CVE, a KB number — and it recognises it and answers
over HTTP. A block of text becomes a task: with a `callback_url` Ravn answers `202` with an id
straight away and delivers the results signed on the callback; without one it holds the
connection and answers the finished task on the same session.

Ravn is the **central gateway to the intelligence services** (ADR-0028): it holds the provider
API keys (env or `/run/secrets`, redacted from logs) and performs the queries itself, so bots
and MCP clients authenticate to Ravn once and never need their own service keys. Feed ingestion
and alerting live in **bot applications** outside Ravn: bots call the API (REST, or MCP for
assistants) and receive signed answers on a callback URL
([ADR-0025](docs/adr/0025-fire-and-forget-bots-lookup-cache.md),
[docs/bots.md](docs/bots.md)).

> *Ravn* is Norwegian for raven. In Norse myth, Odin's ravens flew out over the world every day
> and came back to tell him what they had seen. Ravn does the same with indicators of
> compromise — the bots are the ravens' wings.

**Start here:** [docs/SIMPLE.md](docs/SIMPLE.md) — the simple six-step guide: create the
post-quantum key pair, set the `.env` variables, query manually with curl, connect OpenClaw to
the MCP endpoint, deploy the service, and what the CI/CD pipeline does.

## What it is

- One HTTP service (port 8080): REST API under `/v1`, bot surface under `/bot`, MCP at `/mcp`,
  health endpoints. Everything but `/healthz`, `/readyz`, `/health` and `/v1/bot/jwks` needs a
  bearer token.
- Six lookup functions ship (`ip`, `domain`, `url`, `hash`, `vulnerability`, `email`), defined as YAML
  in `lookups/` — adding one needs no Python. Each lookup is fanned out to the configured
  **providers** (YAML in `providers/`, keys held centrally by Ravn, ADR-0028) and the answer
  carries one `entries[]` verdict per provider. Repeat questions are answered from a
  per-indicator lookup cache; results are not stored by id (ADR-0025).
- Fire-and-forget tasks with signed, piece-by-piece callback deliveries (ADR-0022/0025).
- Managed tokens (`RAVN_ADMIN_SECRET` → `/v1/tokens`) and **signed bot credentials** — ML-DSA-65
  post-quantum bearer tokens and unique webhook URLs, 1–365 days or forever, verified with the
  central public key on every request (ADR-0026/0027, [docs/api-tokens.md](docs/api-tokens.md),
  [PLAN-TOKENIZATION.md](PLAN-TOKENIZATION.md)).
- MCP over Streamable HTTP for AI assistants (ADR-0012) — the 2026-07-28 MCP spec has no
  WebSocket transport, so bots use REST, not WebSockets (ADR-0025).
- Events log to stdout/stderr so `docker logs` catches everything; optional rotating JSONL file.

## Run it

```sh
cp env.example .env          # set RAVN_API_TOKEN, RAVN_ADMIN_SECRET, RAVN_CALLBACK_MASTER_SECRET
docker compose run --rm ravn --check   # validate the configuration
docker compose up -d --build          # or: docker compose up -d with the published image
```

Development from a checkout: `uv sync`, `uv run pytest`, `uv run ruff check .`, `uv run mypy`,
`uv run ravn --check`, `uv run ravn`. See [docs/SIMPLE.md](docs/SIMPLE.md) for all of it, including
Kubernetes and CI/CD.

## Documentation

| Document | Contents |
|---|---|
| [docs/SIMPLE.md](docs/SIMPLE.md) | The simple guide: keys, .env, manual queries, OpenClaw MCP, deploy, CI/CD |
| [docs/deploy-kubernetes.md](docs/deploy-kubernetes.md) | Kustomize deployment on Kubernetes (`deploy/kustomize/`) loading the prebuilt CI image by digest, and the CI release pipeline |
| [docs/commands.md](docs/commands.md) | Endpoint catalogue with example payloads |
| [docs/configuration.md](docs/configuration.md) | Environment variables, secrets, lookup files, the image |
| [docs/bots.md](docs/bots.md) | The bot contract: callbacks, signatures, `/bot/*` |
| [docs/api-tokens.md](docs/api-tokens.md) | Token and signed bot credential management |
| [docs/architecture.md](docs/architecture.md) | Components, data model, security model, logging |
| [docs/adr/](docs/adr/) | Architecture decision records |
| [PLAN-TOKENIZATION.md](PLAN-TOKENIZATION.md) | The signed bot access plan (implemented, ADR-0026/0027) |
| [TODO.md](TODO.md) | Open and planned work |
| [CLAUDE.md](CLAUDE.md) | Conventions for contributors and AI assistants |

## Tech stack

Python 3.14 + uv (locked, PURL-named in the SBOM) · FastAPI + Pydantic + uvicorn · the official
`mcp` SDK (Streamable HTTP) · ML-DSA-65 via `cryptography` · SQLite (+ optional Redis for the
event log) · ruff + mypy (strict) + pytest + respx · `python:3.14-alpine` image, non-root,
consumed by digest (ADR-0021). CI (`.github/workflows/build.yml`) runs lint/types/tests and
builds a signed, SBOM-attested multi-arch image to GHCR.

## Release flow

Automated bump + tag (the version is never hardcoded — it is read back from uv into `$VERSION`):

```sh
scripts/release.sh minor "short summary"   # patch | minor | major
# runs tests/lint/types, `uv version --bump`, `uv lock`, commits "release v$VERSION",
# pushes develop, then tags and pushes v$VERSION
```

Then in the GitHub web UI: Pull requests → New → base `main`, compare `develop` → merge.
The main push runs the release job, which finds `v$VERSION` (`git tag --merged HEAD`) and
publishes the release with `ghcr.io/hackitguys/ravn@sha256:<digest>` in the body. Pin that
digest with `scripts/pin-image-digest.sh sha256:<digest>` and deploy with kustomize (step 5 of
[docs/SIMPLE.md](docs/SIMPLE.md)). Full detail: [docs/deploy-kubernetes.md](docs/deploy-kubernetes.md).

## Contributing

Read [CLAUDE.md](CLAUDE.md) first: it is written for human contributors as much as for AI
assistants.

## License

[MIT](LICENSE) © 2026 HackITGuys
