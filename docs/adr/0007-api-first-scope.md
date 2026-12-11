# ADR-0007: The API is the product; other interfaces are paused

- **Status:** Accepted
- **Date:** 2026-12-11
- **Amends, without superseding:** [ADR-0006](0006-open-access.md) (access and TLP rules are unchanged)

## Context

v0.1 shipped Ravn as one engine behind four interfaces: a Discord bot, a REST API, a CLI and a planned MCP server. The engine, the provider adapters, the TLP model and the degradation behaviour were all built for that shape and are sound.

The team's need has changed. What is wanted now is a service that other programs can call: scripts, SOAR playbooks, investigation notebooks and AI assistants that already have their own interface and need enrichment data, not a chat reply. Maintaining four front ends for one engine splits effort across rendering, chat permissions, slash-command registration and text output — none of which serves a programmatic caller. The Discord bot also holds the richest surface area of the four, and it is the least used of them at this point.

Two new source families are wanted as well: Have I Been Pwned, Criminal IP, and Microsoft's own CVE and KB data ([project description §4](../project-description.md#4-services)).

## Decision

1. **The FastAPI application is the product.** The scope is the `/v1` task API, its OpenAPI schema, and the sources behind it. It is described in [docs/project-description.md](../project-description.md).
2. **The other interfaces are paused, not removed.** The Discord adapter, the CLI and the `RAVN_DISCORD_*` settings stay in the tree, stay tested, and receive no new features. Removing them would delete working code and the ability to answer "what did Ravn say in chat" if that need returns.
3. **The engine, the provider interface and the response schema do not change.** [ADR-0001](0001-ports-and-adapters.md) still holds: the API is one adapter over the shared engine, and it contains no task logic.
4. **Access and TLP are unchanged.** One bearer token ([ADR-0006](0006-open-access.md)), no per-caller restrictions, no TLP ceiling on output, query TLP as OPSEC.
5. **Requirements keep their IDs.** Requirements for the paused interfaces are not withdrawn and not renumbered; they are simply not required for the current scope. New requirements get the next free IDs, as before.
6. **New sources are added in this order:** Microsoft MSRC (no credential, extends the existing `cve` task), Have I Been Pwned, Criminal IP. Each gets a provider module, a task entry where it belongs, fixtures and failure-mode tests, exactly as [providers.md](../providers.md) describes.

## Consequences

- **One surface to keep honest.** OpenAPI becomes the interface contract. A breaking change to the response schema is a breaking API change and needs versioning, where it used to be a chat-formatting change.
- **The API's error semantics matter more.** `401`, `403`, `404` and `422` must stay distinguishable, and a failing source must never surface as a `5xx`.
- **Discord and CLI rot slowly.** Their tests still run, but a change to the engine must now be checked against adapters nobody exercises in production. If they stay paused long enough to become a liability, delete them with a new ADR.
- **`docs/commands.md` and `docs/platform.md` describe paused work.** They stay as written, marked as paused at the top rather than deleted.
- **The API needs operational affordances a bot did not:** a stable schema, a documented rate-limit and error model, and result retention that outlives a conversation.
- **This decision is explicitly reversible.** If chat comes back into scope, the pause costs a README edit and, at most, a small amount of catch-up in one adapter.
