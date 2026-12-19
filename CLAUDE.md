# CLAUDE.md: working on Ravn

Ravn is HackITGuys' threat-intelligence enrichment API (Python 3.15). This file is for **anyone** changing the code, human or AI assistant. Ravn must stay maintainable without AI tools, so every rule here is also written for a human reader.

**Status:** v0.2. See [TODO.md](TODO.md) for open work. If code and docs disagree, fix one of them in the same change.

## Read first

- [docs/SIMPLE.md](docs/SIMPLE.md): the six-step how-to (keys, .env, queries, OpenClaw MCP, deploy, CI/CD)
- [docs/architecture.md](docs/architecture.md): layout, data model, security model, logging
- [docs/bots.md](docs/bots.md) and [docs/commands.md](docs/commands.md): the bot contract and the endpoint catalogue
- [docs/api-tokens.md](docs/api-tokens.md): API token and signed bot credential management
- [docs/adr/](docs/adr/): decisions. Don't contradict an ADR; propose a new one instead. Reference ADR numbers in tests and commit messages

## Commands

```sh
uv sync                      # install (uses uv.lock)
uv run pytest                # tests (no network; see below)
uv run ruff check . && uv run ruff format --check .
uv run mypy                  # strict
uv run ravn                  # serve the API and housekeeping
uv run ravn --check          # validate env and the lookup files, warn about unset secrets, then exit (CI runs this)
```

## Layout

- `src/ravn/core/`: engine, IoC handling, models, lookup functions, tasks, callbacks, tokens, bot credentials, signing keys, stores, db
- `src/ravn/adapters/`: `api.py` (the REST API, `/bot/*`, health and metrics) and `mcp.py` (MCP over Streamable HTTP at `/mcp`, architecture §15)
- `src/ravn/services.py`: wires everything; `__main__.py`: the `ravn` command
- `lookups/*.yaml`: lookup function definitions
- `tests/`, with shared fixtures in `tests/conftest.py`

Since ADR-0022 there are **no providers, feeds or subscribers** in this repository — bot
applications own sources, ingestion and alerting, and talk to Ravn over the API and signed
callbacks ([docs/bots.md](docs/bots.md)). Do not re-add them; build or extend a bot.

## How to add things

- **New lookup function:** follow [.claude/skills/add-lookup/SKILL.md](.claude/skills/add-lookup/SKILL.md). A lookup function that loads is an MCP tool automatically (ADR-0012), so nothing else needs changing.
- **New endpoint:** add it to the API adapter. Never put lookup logic in an adapter (ADR-0001).
- **New bot behaviour** (a source, a feed, an alert sink): that is a bot application, outside this repo — see docs/bots.md for the contract.

## Rules

**Code**
- Type-annotate everything, and keep `mypy --strict` clean.
- Use Pydantic models at every boundary (config, provider responses you keep, API).
- Prefer plain, explicit code over clever code. A future maintainer may have no AI help.
- Add a dependency only if it is open source or free to use, maintained and wheel-installable; it is then identified by its PURL (`pkg:pypi/…`) in `uv.lock` and the image SBOM (ADR-0021).
- Sync SDKs go through `asyncio.to_thread`. Never block the event loop.

**Security**
- Treat everything from a caller or an imported file as untrusted: escape it and length-limit it.
- Never fetch a caller-supplied URL; the only outbound calls are the signed deliveries to registered `callback_url`s (https only, no redirects, no credentials in the URL).
- Never log secrets, and never put them in API errors.
- Tokens, bot credentials and callback secrets are hashed at rest; never log secrets or put them in API errors (ADR-0023, ADR-0026).

**Naming**
- *Task* means one thing only: an asynchronous job (`POST /v1/tasks`, `core/jobs.py`). A single
  question is a *lookup function* (`lookups/*.yaml`, `POST /v1/lookup/{function}`). The scan
  family was removed with the providers (ADR-0022). Don't introduce a third sense of either.

**Access**
- TLP is dropped (ADR-0024); labels live with the bots.
- Ravn has no access control beyond bearer tokens: everyone who holds a valid credential sees everything (ADR-0006). Don't add filtering or per-caller checks; a change to this needs a new ADR.
- Token management lives only in `/v1/tokens` and `/v1/bot/*` behind the admin secret (ADR-0023, ADR-0026).

**Logging**
- Use the RFC 5424 levels from `ravn.logging`. NOTICE is the default and is for significant events (start/stop, task lifecycle, token create/revoke, callback failures); details go at INFO/DEBUG.
- IoC values only at INFO or lower.

**Tests**
- Never call live APIs in tests or CI. `tests/conftest.py` blocks every non-loopback connection. Mock HTTP with the plain `@respx.mock` decorator (respx's global router).
- **Sanitise fixtures:** remove API keys, account IDs, emails and anything personal, and replace real victim data with documentation values (RFC 5737 IPs, `example.com`).
- Cover the failure modes of every boundary: bad/revoked tokens (401), bad callback URLs (422), callback delivery 5xx/timeout with retry, malformed lookup files.

**Docs**
- Update the docs in the same change as the behaviour, including `docs/commands.md` for any
  endpoint change.
- New decision → new ADR; never rewrite an accepted one.

## Claude Code helpers in this repo

These are optional helpers; nothing in the project depends on them.

- **Skills** (`.claude/skills/`): `add-lookup`
