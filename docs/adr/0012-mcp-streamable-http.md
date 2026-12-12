# ADR-0012: MCP over Streamable HTTP, one tool per lookup function

- **Status:** Accepted
- **Date:** 2026-12-12
- **Amends:** [ADR-0008](0008-remove-chat-interfaces.md) (MCP comes back, as a second adapter
  over the same engine), [ADR-0001](0001-ports-and-adapters.md) (there are two adapters again)
- **Does not change:** [ADR-0006](0006-open-access.md) (one token, no per-caller access),
  [ADR-0009](0009-endpoint-families.md) and [ADR-0011](0011-scans-are-tasks.md) (a scan is still
  a task), [ADR-0007](0007-api-first-scope.md) (the API stays the product)

## Context

[ADR-0008](0008-remove-chat-interfaces.md) removed MCP as a name: it had never been more than a
settings flag, and a paused interface nobody ran was a liability. What has changed is the caller,
not the engine. Assistants and agent frameworks now speak the Model Context Protocol, and an
analyst working inside one of them should be able to ask Ravn what it knows about an indicator
without writing an HTTP client first.

The engine already answers that question: a lookup function runs the same providers, in the same
order, with the same TLP rules, whatever called it. The REST API turns a request into a `Request`
and a `LookupResult` into JSON (ADR-0001); MCP should do exactly that and nothing more.

Two things are deliberately not in this change. **Tasks and scans stay out**: a scan is a task
(ADR-0011), a tool call is answered before it returns, and an MCP surface for asynchronous work
needs a decision about how a model follows an event log. **The output is not standardised**: each
tool returns what each source sent, so the first callers can tell us which shape is worth
committing to before it becomes a compatibility promise.

## Decision

1. **MCP is a second adapter**, `src/ravn/adapters/mcp.py`, served by the API app at `/mcp` with
   the Streamable HTTP transport. One process, one port, one `RAVN_API_TOKEN`
   ([ADR-0006](0006-open-access.md)): a request without the token is a `401`, exactly like a
   `/v1` call.
2. **One tool per loaded lookup function**, named `lookup_<function>` and built from
   `lookups/*.yaml` at startup. A function an operator adds to `RAVN_LOOKUPS_DIR` is a tool on
   the next start; no code changes, no second registry. The tool description carries the
   function's own description and the indicator types it accepts.
3. **A tool call runs the engine, not a parallel path.** It parses the indicator through
   `Engine.targets()`, runs `Engine.run_targets()` and therefore obeys the same OPSEC check, the
   same timeouts, the same cache and the same providers as `POST /v1/lookup/{function}`
   (FR-IF-06). A block or a range expands exactly as it does over HTTP.
4. **The answer is the raw source payload.** Each target is `{ioc, verdict, tlp, sources[]}` and
   each source is `{provider, name, status, tlp, data, error?}`, with `data` being the JSON that
   source returned, unmodified. A row without data says why in `status` and `error`. Standardising
   this shape is a later change that renames no tool.
5. **Input errors are tool errors.** An invalid indicator, a private or reserved address, a
   block over `RAVN_CIDR_MAX_ADDRESSES` or an unknown `tlp` label comes back as a tool error with
   the text the REST API would include in its `422`, so the model sees it and can correct itself.
6. **The SDK is `mcp`, the official Python SDK** ([ADR-0003](0003-sdk-policy.md)): open source,
   maintained, wheel-installable. It supplies the transport, the session handling and the tool
   schema derivation; Ravn supplies the tools.
7. **DNS-rebinding protection is off on the endpoint.** It would admit only `localhost`, and Ravn
   binds `RAVN_API_HOST` behind a proxy whose hostname it cannot know; the REST routes validate no
   `Host` header either. The bearer token is the boundary.

## Consequences

- **Two adapters, one engine.** ADR-0001's rule holds again and the fixed cost is small: the MCP
  adapter holds no lookup logic, and both adapters parse targets through `Engine.targets()`, which
  is why that helper moved out of the API adapter.
- **A new dependency and its tree** enter the image: `mcp` with `mcp-types`, `httpx2`,
  `sse-starlette`, `pyjwt`/`cryptography`, `jsonschema` and `python-multipart`. They are
  recorded in `pyproject.toml` and locked in `uv.lock`.
- **`/mcp` is not in the OpenAPI schema** and does not change the REST surface. An MCP client
  discovers the tools through `tools/list`, which mirrors `GET /v1/lookups` for the lookup family.
- **Scans and tasks are not reachable over MCP yet**, so an assistant cannot submit an indicator.
  That keeps the OPSEC decision (a scan publishes the indicator) in one place: a caller that needs
  it uses `POST /v1/scan/{function}`, where the query TLP is enforced. Exposing scans is a later
  ADR about tasks over MCP.
- **The raw payload shape is now visible to callers.** It is honest and cheap, but every consumer
  sees each source's own vocabulary. Standardising it will be a breaking change to any client
  written against it, which is why it is written down here as temporary.
- **A database of results is still written on every tool call**, because the engine stores what it
  answers. Retention (`RAVN_RESULT_RETENTION`) applies unchanged, and a tool call's result can be
  exported with `GET /v1/results/{id}/stix` like any other.
- **Requirements:** FR-IF-09 is the new requirement. FR-IF-04 stays withdrawn: the requirement it
  described (a settings-driven server that was never built) is not this one.
- **The tool list follows the configuration, not the docs.** `docs/commands.md` lists the shipped
  tools; a deployment that overrides a function sees its own names in `tools/list`.
