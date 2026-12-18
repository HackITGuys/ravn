# ADR-0019: MCP tools stream each source's answer and return the agent dataset

- **Status:** Accepted
- **Date:** 2026-12-18
- **Amends:** [ADR-0012](0012-mcp-streamable-http.md) (how a tool call reports progress and what it returns), [ADR-0013](0013-standard-ioc-response.md) (the REST surface keeps the standard response; the MCP surface answers with the agent dataset)
- **Does not change:** [ADR-0006](0006-open-access.md) (one token), [ADR-0009](0009-endpoint-families.md) and [ADR-0011](0011-scans-are-tasks.md) (scans and tasks are still not tools), [ADR-0014/0016](0016-reply-cache-per-provider-keys.md) (the reply cache and `no_cache`, FR-ENG-14)

## Context

ADR-0012's tools answered one question with the standard IOC response in one piece, after every
source had answered. An agent calling the tools one after another — each function in series —
would see nothing until each call completed, and the raw per-source payloads leave the model
to guess what a verdict or a score means. The question was whether a tool should instead run
the lookups as a background task and return everything at once when it finishes (the
`POST /v1/tasks` shape). That keeps a tool call bounded but makes the agent wait for the whole
block and hides progress; the synchronous in-series call with streaming keeps the same
semantics as `POST /v1/lookup/{function}` and lets the agent read each source's answer the
moment it arrives.

## Decision

1. **A tool call streams, it does not defer to a task.** Each `lookup_<function>` tool still
   runs `Engine.run_targets()` in series per target and answers before it returns. The engine
   takes an optional `on_finding` hook (`Engine.run_targets(..., on_finding=...)`) that is
   awaited with every finding — fresh, cached, skipped, error or timeout — the moment its
   provider task completes (`_drain`, `asyncio.FIRST_COMPLETED` inside the same overall
   timeout, so FR-ENG-02 is unchanged). The MCP adapter turns each finding into an
   `AgentEvent` and sends it as a `notifications/progress` message; a client that did not
   send a progress token simply gets no notifications and the same final result.
2. **The tool's result is the agent dataset**, built by `ravn.core.agent.agent_response_of`:
   the standard response's envelope (`lookup`, `kind`, `targets`, `results`) whose `entries`
   are `AgentEntry` objects — the standard entry fields (ADR-0013), but with duplicated values
   removed (`facts` by label+value, `tags`, `links`; the engine already deduplicates targets and
   cached findings) and one added `context` block per entry: the provider's `about` line (what
   its lookup does, e.g. "looks the file hash up in MalwareBazaar (abuse.ch malware sample
   database)"), the shared `verdict_meaning` (severity order malicious > suspicious >
   harmless > unknown, and how the aggregate is computed) and the provider's `score_meaning`
   (what its 0-100 score means, e.g. AbuseIPDB's abuse confidence percentage). Providers carry
   these as the `about` / `score_meaning` class variables on `BaseProvider`; a provider without
   them gets a generic fallback. Composing answers and context for the user is the model's
   job; Ravn only supplies the data and the reading instructions.
3. **MCP answers are cached but never published.** A tool call goes through the same engine, so
   its reply is stored and reply-cached exactly like a REST lookup (FR-ENG-14), and it is
   never sent to a subscriber: only tasks publish (ADR-0010), and a lookup — REST or MCP — never
   has. `no_cache: true` on the tool bypasses both caches for that call: nothing is read,
   nothing is written.
4. **Streaming is additive.** `on_finding` is optional; without it the engine runs exactly the
   code path it ran before, and the REST API is untouched — `POST /v1/lookup/{function}` and
   `GET /v1/results/{id}/json` keep returning the standard IOC response (ADR-0013/0017).

## Consequences

- **The agent dataset is a second wire shape, MCP-only.** It is a superset of the standard
  entry (same fields plus `context`, with deduplicated lists), so a consumer can treat both
  uniformly, but the two shapes are documented separately: ADR-0013 for REST, this ADR for
  `/mcp`. Changing the REST shape still needs its own ADR.
- **Progress notifications carry `AgentEvent`: the entry without `result_id`**, because the
  result id is minted when the result is stored, after the last source answered. The final
  tool result carries full `AgentEntry` objects with `result_id`, so the streamed pieces and
  the result are consistent.
- **Providers gained two class variables** (`about`, `score_meaning`) that the `add-provider`
  skill should mention; they are plain text shown to LLM agents, never interpreted.
- **No new dependency:** progress notifications are part of the `mcp` SDK's Streamable HTTP
  transport (`Context.report_progress`); without a request context or a progress token the
  call is a no-op, so direct `call_tool` in tests is unaffected.
- **Requirements:** FR-IF-10 is the new requirement. FR-IF-09 keeps holding for the transport,
  tools and engine path.
