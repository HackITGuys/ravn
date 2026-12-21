# ADR-0030: Per-provider calls and whole-CIDR lookups on every interface

- **Status:** Accepted
- **Date:** 2026-12-21
- **Amends:** [ADR-0012](0012-mcp-streamable-http.md) (more MCP tools), [ADR-0025](0025-fire-and-forget-bots-lookup-cache.md) (cache key gains a provider scope), [ADR-0028](0028-centralised-providers.md) (provider schema gains per-type request overrides and a `cidr` type), [ADR-0029](0029-provider-libraries-for-complex-apis.md) (the shodan library adapter answers CIDRs).

## Context

A lookup function fans out to *every* configured provider that accepts the indicator type, and a CIDR block was always exploded into its individual addresses (capped at `RAVN_CIDR_MAX_ADDRESSES`, default 16). That is the right default for a chat bot, but wrong for attack-surface management: enriching a discovered range means either N provider calls per address, or no per-tool control at all — you cannot ask "just Shodan about this /24" without also paying for AbuseIPDB, OTX, VirusTotal, … on every address. Several providers can answer a whole range in **one** call (Shodan `net:` search, CriminalIP CIDR report, ipinfo batch), which is both faster and cheaper than per-address calls on providers that bill per query.

## Decision

1. **A new IoC type `cidr`** (a normalised block such as `203.0.113.0/24`; host bits cleared). The `ip` lookup function accepts `[ipv4, ipv6, cidr]`.
2. **Whole-range by default.** Given a CIDR value, `POST /v1/lookup/ip` (and `/bot/lookup/ip`, `/bot/ip`, MCP `lookup_ip`) produces **one** `cidr` target and queries only the providers that accept `cidr` — the others are skipped, not queried per address. There is **no size cap** in whole-range mode: the block is one provider query however large (the cost is the provider's, e.g. Shodan query credits, and that is accepted). The public-only guard stays: a block overlapping any private/reserved/special range is refused (overlap-checked against a fixed block list, never materialised). An `a-b` range is not a CIDR and is always expanded as before.
3. **Togglable explosion.** Every lookup input gains `explode: bool = false`; `"explode": true` on a CIDR value restores the old behaviour — individual addresses, still capped at `RAVN_CIDR_MAX_ADDRESSES`. MCP tools take an `explode` argument with the same default.
4. **Dedicated per-provider calls on every interface** (ADR-0028's fan-out stays the default):
   - REST: `POST /v1/provider/{provider}/lookup/{function}` and `GET /v1/providers`.
   - Bot: `POST /bot/provider/{provider}/lookup/{function}` and `GET /bot/providers`; the webhook `/bot/hook/<id>.<sig>` accepts an optional `provider` field.
   - MCP: one tool `provider_<provider>_<function>` for every (provider, function) pair the provider can answer.
   A per-provider call queries only that provider; a provider that does not accept the indicator's type is a refusal (HTTP 403 / MCP tool error), not a silent skip — except whole-range mode, where non-`cidr` providers are simply not part of the fan-out.
5. **Cache separation.** The lookup cache key becomes `"<function>|<provider or *>|<ioc type>|<value>"` (ADR-0025 amended): a single-provider answer never collides with, or poisons, the combined fan-out. The response envelope gains `provider: "<name>"` on per-provider calls (null on combined calls).
6. **Provider schema extension** (`providers/*.yaml`): `accepts` may list `cidr`; a `path_map` value may now be a mapping — a full per-type request override `{path, method, body_json, body_form}` — so one provider can answer single addresses with `GET /{value}/json` and a CIDR with `POST /batch`; `body_json` may be a **list**, rendering a JSON array body (`["{value}"]`, ipinfo's batch shape). A CIDR value keeps its `/` literal in request paths (no `%2F`). Library-backed providers get the same capability in their adapter (shodan: `api.search("net:<cidr>")`).
7. **Wired for whole-range queries:** `shodan` (`net:` search via the client library, query credits spent on the range), `criminalip` (`GET /v1/cidr/report/{value}`), `ipinfo` (`POST /batch` with the block in a JSON array). Any other provider can opt in with `accepts: [cidr]` plus a `path_map.cidr` entry or a library branch.

## Consequences

- Attack-surface tooling can enrich a range with one call per CIDR-capable tool (`POST /v1/provider/shodan/lookup/ip {"value": "203.0.113.0/24"}`) and run single tools (`provider_ipinfo_ip`, …) without triggering the whole fan-out; `explode: true` is the escape hatch when per-address data is wanted.
- `RAVN_CIDR_MAX_ADDRESSES` still caps *exploded* lookups only; whole-range lookups are uncapped by decision (the provider prices the range). Private/reserved blocks remain refused in both modes.
- Task text (`POST /v1/tasks`) now recognises CIDR blocks: they route to the `ip` function and are queried whole by default.
- The MCP tool count grows to (functions) + (provider × function pairs); names stay within the MCP name rules (`provider_shodan_ip`).
- Verdict aggregation, key custody, redaction, `not_configured` semantics and the per-function lock are unchanged; per-provider results are cached under their own scope and retrieved by the same `result_id` mechanism.
