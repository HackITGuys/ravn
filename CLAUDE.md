# CLAUDE.md: working on Ravn

Ravn is HackITGuys' threat-intelligence enrichment bot (Python 3.14). This file is for **anyone** changing the code, human or AI assistant. Ravn must stay maintainable without AI tools, so every rule here is also written for a human reader.

**Status:** v0.1. See the implementation status in [docs/requirements.md](docs/requirements.md). If code and docs disagree, fix one of them in the same change.

## Read first

- [docs/architecture.md](docs/architecture.md): layout, data model, TLP, security model, logging
- [docs/requirements.md](docs/requirements.md): requirement IDs (FR-…, NFR-…). Reference them in tests and commit messages
- [docs/providers.md](docs/providers.md) and [docs/commands.md](docs/commands.md): sources and tasks
- [docs/adr/](docs/adr/): decisions. Don't contradict an ADR; propose a new one instead

## Commands

```sh
uv sync                      # install (uses uv.lock)
uv run pytest                # tests (no network; see below)
uv run ruff check . && uv run ruff format --check .
uv run mypy                  # strict
uv run ravn check-config     # validate env + YAML
uv run ravn i18n extract     # refresh messages.pot after changing user-facing text
```

## Layout

- `src/ravn/core/`: engine, IoC handling, models, tasks, cache, rate limiting, stores, db
- `src/ravn/intel/`: TLP, STIX, TAXII, MISP, feeds, intel store
- `src/ravn/providers/`: one module per source (or per family, e.g. `abusech.py`), registered in `__init__.py`
- `src/ravn/adapters/`: `discord/`, `api.py` (REST), `text.py` (CLI), `render.py` (shared, safe output)
- `src/ravn/services.py`: wires everything; `cli.py`: the `ravn` command
- `tasks/*.yaml`: task definitions
- `tests/`, with shared fixtures in `tests/conftest.py` and data in `tests/providers/fixtures/<name>/`

## How to add things

- **New source:** follow [.claude/skills/add-provider/SKILL.md](.claude/skills/add-provider/SKILL.md).
- **New task:** follow [.claude/skills/add-task/SKILL.md](.claude/skills/add-task/SKILL.md).
- **New chat platform:** add a new adapter package. Never put task logic in an adapter (ADR-0001). Document it in [docs/platform.md](docs/platform.md).

## Rules

**Code**
- Type-annotate everything, and keep `mypy --strict` clean.
- Use Pydantic models at every boundary (config, provider responses you keep, API).
- Prefer plain, explicit code over clever code. A future maintainer may have no AI help.
- Add a dependency only if it is open source or free to use, maintained and wheel-installable (ADR-0003). Record it and its licence in `docs/providers.md` if it is a source SDK.
- Sync SDKs go through `asyncio.to_thread`. Never block the event loop.

**Security**
- Treat everything from a source or an imported file as untrusted: escape it and length-limit it.
- Never fetch a user-supplied URL. Providers only call their own `base_urls` (NFR-SEC-02).
- Defang every IoC in chat output. Send every message with `AllowedMentions.none()` and embeds suppressed.
- Never log secrets, and never put them in chat errors.
- `lookup()` must not change anything at the source. Anything that sends data goes in `submit()`.

**TLP and access**
- Every `Finding` carries a TLP.
- Ravn labels with TLP but never filters by it, and it has no access control: everyone who can use it sees everything (ADR-0006). Don't add filtering or per-user checks in adapters or providers; a change to this needs a new ADR.
- The query TLP is OPSEC: at AMBER or higher, submit tasks are refused and `discloses_query` providers are skipped. That check lives only in the engine.

**i18n**
- Every user-facing string goes through gettext. Only English (`en`) has content; `nb` and `es` catalogs exist and fall back to English.
- Never translate data from sources. See [docs/i18n-glossary.md](docs/i18n-glossary.md).

**Logging**
- Use the RFC 5424 levels from `ravn.logging`. NOTICE is the default and is for significant events (start/stop, invocations, feed syncs); details go at INFO/DEBUG.
- IoC values only at INFO or lower.

**Tests**
- Never call live APIs in tests or CI. `tests/conftest.py` blocks every non-loopback connection. Mock HTTP with the plain `@respx.mock` decorator (respx's global router).
- **Sanitise fixtures:** remove API keys, account IDs, emails and anything personal, and replace real victim data with documentation values (RFC 5737 IPs, `example.com`).
- Cover the failure modes for every provider: 401/403, 404/empty, 429 with `Retry-After`, 5xx, timeout, malformed JSON.

**Docs**
- Update the docs in the same change as the behaviour.
- New decision → new ADR. A new requirement gets the next free ID; never reuse IDs.

## Claude Code helpers in this repo

These are optional helpers; nothing in the project depends on them.

- **Agents** (`.claude/agents/`):
  - `vulnerability-investigator`: read-only security review of code and design
  - `translator`: maintains translation catalogs and translates text
  - `docs-keeper`: finds and fixes drift between code and docs
  - `test-engineer`: writes fixture-based tests
- **Skills** (`.claude/skills/`): `add-provider`, `add-task`
