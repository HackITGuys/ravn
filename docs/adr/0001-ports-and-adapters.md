# ADR-0001: Ports and adapters, one engine for every interface

- **Status:** Accepted
- **Date:** 2026-10-31

## Context

Ravn must serve Discord first and Slack, Mattermost, Microsoft Teams and possibly Matrix later. It must also offer a REST API, an MCP server for AI assistants and a CLI. Each platform has its own SDK, event model, formatting rules and limits. If enrichment logic lived inside a platform integration, every new platform would mean rewriting it, and behaviour would drift between platforms.

## Decision

- **All logic lives in a platform-independent core:** IoC parsing, access, TLP, tasks, providers, intel store, cache and rate limits.
- **Every front end is an adapter.** An adapter only:
  1. receives input and builds a `Request`
  2. calls the engine
  3. renders the `TaskResult` in the platform's own format
- **Sources are adapters too** (providers), behind one `BaseProvider` interface.
- **Enrichment tasks are declarative YAML**, so new combinations of sources need no code.

## Consequences

- A new chat platform is one new package in `src/ravn/adapters/`. Nothing in the core changes.
- Behaviour is the same on every interface and can be tested once, against the engine.
- Adapters must not grow business logic. Reviews (and the `vulnerability-investigator` agent) check for this.
- The rendering layer needs per-platform work for limits and formats ([platform.md](../platform.md)).
