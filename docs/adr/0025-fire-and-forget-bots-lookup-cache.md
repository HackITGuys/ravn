# ADR-0025: Fire-and-forget bots: per-indicator lookup cache, per-function serialization, piece-by-piece callbacks; stored results removed; MCP stays on Streamable HTTP

- **Status:** Accepted
- **Date:** 2026-12-17
- **Amends:** [ADR-0022](0022-remove-providers-feeds-subscribers.md) (callbacks become piece by piece; results are not stored anymore), [ADR-0012](0012-mcp-streamable-http.md) (transport evaluated against the 2026-07-28 spec; concurrency made explicit)
- **Plan for what this does not cover:** bot bearer tokens and unique webhooks signed with a central key pair are planned in [PLAN-TOKENIZATION.md](../../PLAN-TOKENIZATION.md) (a follow-up ADR will record that decision)

## Context

ADR-0022 made bots the integration points and left three things open: every lookup answer was
stored as a retrievable "result" (`results` table, `GET /v1/results/{id}/json`), task dispatch
ran all lookups of a task through one concurrency semaphore with no notion of type, and the
MCP transport choice (Streamable HTTP vs WebSocket) was unexamined. The owner wants bots to be
fire-and-forget clients over REST/TCP: ask, get the handle straight away, and receive the answer
on a callback URL — as a whole or piece by piece — while repeat questions about the same
indicator are answered from a cache instead of running the lookup again.

The MCP specification (revision 2026-07-28; architecture and server-concepts) was evaluated: it
standardizes exactly two transports, **stdio** and **Streamable HTTP**; the old HTTP+SSE
transport is deprecated and **WebSocket is not an MCP transport**. So `/mcp` stays on
Streamable HTTP, and bots never use WebSockets — they use the REST API.

## Decision

1. **Stored results are removed.** The `results` table and `GET /v1/results/{result_id}/json`
   are gone (schema v5). A `LookupResult` is still the engine's answer and keeps its UUIDv7 `id`,
   but that id only identifies the cache entry; there is no retrieval-by-id endpoint. The
   response envelope (`LookupResponse`) is unchanged.
2. **Only individual lookups are cached** (`lookup_cache` table, key
   `"<lookup>|<ioc type>|<normalised value>"` — i.e. one lookup table per core value: hash, IP,
   domain/FQDN, URL, …), with `RAVN_RESULT_RETENTION` as TTL. Whole responses and task
   documents are **not** cached; the cached per-indicator answers are what a recently queried
   question is answered from. The engine checks the cache before running a lookup.
3. **Dispatch is asynchronous across functions, serialized per function.** A task still runs at
   most `JOB_CONCURRENCY` lookups at once, but the engine holds one lock per lookup function, so
   same-type lookups run one at a time — the cache is never bypassed by two concurrent calls
   for the same function — while different functions run in parallel. There is **no rate
   limiting** anywhere.
4. **Callbacks are fire-and-forget, piece by piece or as a whole.** `POST /v1/tasks` answers
   `202` straight away and the task is closed when done. With a `callback_url`, Ravn POSTs each
   finished target to the URL as it completes (signed with the per-call shared secret), and the
   whole task document once more when the task reaches `finished`/`failed`. A lookup call with a
   `callback_url` gets the response envelope POSTed when done. Signing and the shared-secret
   derivation are unchanged (ADR-0022).
5. **Bots use REST over TCP, never WebSockets.** MCP clients (AI assistants) use `/mcp` over
   Streamable HTTP; a client may send several tool calls simultaneously — each `POST /mcp` is an
   independent request handled concurrently, and the engine rules of (2)/(3) apply to them.
6. **Logging goes to stdout and stderr for Docker**: stdout carries everything below WARNING,
   stderr carries WARNING and above, so `docker logs` catches all events; the optional
   rotating JSONL file is unchanged.

## Consequences

- A bot that wants a result later re-asks (the cache answers repeat questions within the
  retention) or keeps what its callback delivered; Ravn keeps no per-result store.
- Revocation/expiry of bot credentials is *not* in this change: tokens remain ADR-0023 tokens.
  Signed bot tokens and unique webhooks (admin-secret issued, 0–365 days or forever, central
  private/public key pair) are planned step by step in
  [PLAN-TOKENIZATION.md](../../PLAN-TOKENIZATION.md).
- The MCP surface is unchanged for clients; only the concurrency guarantee is now explicit and
  tested. Choosing WebSocket for MCP would contradict the 2026-07-28 spec, so it is not done.
- `docker logs` shows NOTICE-and-below on stdout and WARNING+ on stderr; log shippers should
  read both streams.

## Amendment: same-session answer when no callback is registered

A blank or missing `callback_url` on `POST /v1/tasks` / `POST /bot/tasks` no longer means
"fire and forget into the void": the connection is held open (`TaskRunner.wait_terminal`,
woken per event, bounded per poll by `RAVN_EVENT_WAIT_MAX_SECONDS`) and the finished task
document is returned on the same session with `200`. With a `callback_url` the `202` +
signed-callback behaviour is unchanged.
