# CLAUDE.md: working on Ravn

Ravn is HackITGuys' threat-intelligence enrichment API (Python 3.14). This file is for **anyone** changing the code, human or AI assistant. Ravn must stay maintainable without AI tools, so every rule here is also written for a human reader.

**Status:** v0.1. See the implementation status in [docs/requirements.md](docs/requirements.md). If code and docs disagree, fix one of them in the same change.

## Read first

- [docs/architecture.md](docs/architecture.md): layout, data model, TLP, security model, logging
- [docs/requirements.md](docs/requirements.md): requirement IDs (FR-…, NFR-…). Reference them in tests and commit messages
- [docs/bots.md](docs/bots.md) and [docs/commands.md](docs/commands.md): the bot contract and the endpoint catalogue
- [docs/api-tokens.md](docs/api-tokens.md): API token management
- [docs/adr/](docs/adr/): decisions. Don't contradict an ADR; propose a new one instead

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

- `src/ravn/core/`: engine, IoC handling, models, lookup functions, tasks, callbacks, tokens, stores, db
- `src/ravn/intel/`: TLP labels
- `src/ravn/adapters/`: `api.py` (the REST API, health and metrics) and `mcp.py` (MCP over Streamable HTTP at `/mcp`, architecture §15)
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
- Treat everything from a source or an imported file as untrusted: escape it and length-limit it.
- Never fetch a user-supplied URL. Providers only call their own `base_urls` (NFR-SEC-02).
- Never log secrets, and never put them in API errors.
- Tokens and callback secrets are hashed at rest; never log secrets or put them in API errors (ADR-0023).

**Naming**
- *Task* means one thing only: an asynchronous job (`POST /v1/tasks`, `core/jobs.py`). A single
  question is a *lookup function* (`lookups/*.yaml`, `POST /v1/lookup/{function}`). The scan
  family was removed with the providers (ADR-0022). Don't introduce a third sense of either.

**TLP and access**
- Every request and every result carries a TLP label.
- Ravn labels with TLP but never filters by it, and it has no access control beyond bearer tokens: everyone who holds a valid token sees everything (ADR-0006). Don't add filtering or per-caller checks; a change to this needs a new ADR.
- Token management lives only in `/v1/tokens` behind the admin secret (ADR-0023).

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
- New decision → new ADR. A new requirement gets the next free ID; never reuse IDs.

## Claude Code helpers in this repo

These are optional helpers; nothing in the project depends on them.

- **Agents** (`.claude/agents/`):
  - `vulnerability-investigator`: read-only security review of code and design
  - `docs-keeper`: finds and fixes drift between code and docs
  - `test-engineer`: tests for the core and the API
- **Skills** (`.claude/skills/`): `add-lookup`
