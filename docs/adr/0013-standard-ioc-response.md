# ADR-0013: the standard IOC response — one envelope, a flat list of (service, indicator) objects

- **Status:** Accepted
- **Date:** 2026-12-14
- **Amends:** [ADR-0012](0012-mcp-streamable-http.md) (the raw-payload tool answer was explicitly
  temporary; this is the standardised shape it promised)

## Context

Ravn answers the same question — "what do you know about this indicator?" — on three surfaces:
`POST /v1/lookup/{function}`, the MCP tools `lookup_<function>`, and retrieval of a stored result.
Until now each surface had its own shape: the REST API returned nested `LookupResult` documents,
the MCP tools returned each source's raw payload under ad-hoc keys, and a stored result could
only be retrieved as STIX or MISP. The consumers that matter now — MCP clients, LLM agents and
bots — need one predictable JSON structure they can merge and iterate, and every failure needs
one error definition instead of a free-text string.

## Decision

1. **Every IOC response is one `LookupResponse` envelope** (`src/ravn/core/output.py`):
   `lookup`, `kind`, `targets`, a `results` list of per-indicator summaries (`id`, `ioc`,
   `query_tlp`, aggregate `verdict`, `tlp`, `started_at`, `finished_at`), and **`entries`: the
   flat list of objects, one per (service, indicator)**. An indicator asked of five sources
   appears five times; two hashes asked of the same five sources appear ten times. Entries from
   different calls can be concatenated into one list without losing meaning, because every
   entry is self-describing.
2. **Every entry has the same base content** (`LookupEntry`): what was looked up — `service`,
   `service_name`, `lookup`, `kind`, `ioc` (`type`, `value`, `original`), `result_id` — and the
   result that service got — `status`, `verdict`, `score`, `facts`, `tags`, `links`, `tlp`, the
   raw `data` payload, `cached`, `fetched_at` — plus `error`, which is `null` when the lookup
   did not fail.
3. **Failures use one standard error definition** (`ErrorInfo` in `core/models.py`):
   `{"code": <HTTP status or null>, "type": <ErrorType>, "message": <text>}`. `code` is the HTTP
   status the source answered with (401, 403, 429, 5xx, …); it is `null` for failures that never
   reached a source. `type` is one `ErrorType` vocabulary for every source: `http`, `timeout`,
   `quota`, `not_configured`, `disabled`, `opsec`, `unsupported`, `circuit_open`,
   `unsafe_request`, `unreachable`, `parse`, `provider`, `internal`. `Finding.error` changed from
   a plain string to this object, so the schema version was bumped and stored payloads are
   recreated, not migrated.
4. **All three surfaces return this envelope.** `POST /v1/lookup/{function}` returns it directly;
   every MCP tool returns the same JSON; and `GET /v1/results/{id}/json` returns it for a stored
   result, so retrieving fetched data is the same structure as running the lookup
   (`stix` and `misp` exports are unchanged). Task events stay lean and keep referring to results
   by `result_id`; a bot reads the standard response through `/v1/results/{id}/json`.

## Consequences

- **One shape to document, test and consume.** MCP, LLM and bot code iterates `entries` and reads
  `error.code` / `error.type` without per-source special cases. Tool names do not change.
- **The REST lookup response changes shape**: `results` now holds summaries (aggregate verdict,
  TLP, id, timings) instead of full `LookupResult` documents with nested findings; the per-source
  detail moved to the flat `entries` list. This is a breaking change to a v0.1 API; ADR-0012
  already recorded that the tool answer was temporary and would be standardised.
- **`Finding.error` is structured**, which is why `_SCHEMA_VERSION` moved to 3 and the `cache`
  and `results` tables are dropped and recreated at startup (they only live for the retention
  window anyway). Provider helpers (`error`, `skipped`, `timeout_finding`) build `ErrorInfo`, and
  the HTTP status is captured from `httpx.HTTPStatusError` instead of being discarded.
- **The aggregate verdict per indicator is not lost**: it stays on the stored `LookupResult` and
  in the `results` summaries of the envelope (and in STIX/MISP exports).
- **Requirements:** FR-OUT-07 is the new requirement; FR-IF-03, FR-IF-09 and FR-OUT-06 are amended.
