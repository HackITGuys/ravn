# ADR-0024: Drop TLP

- **Status:** Accepted
- **Date:** 2026-12-16
- **Supersedes:** ADR-0006 (open access was defined around TLP labels; the token is now simply
  the only gate), and the TLP parts of ADR-0002

## Context

Ravn carried TLP 2.0 labels on every request and result so analysts knew how far an answer
could be shared. With ADR-0022 the enrichment itself moved to bots: Ravn just recognises
indicators, fetches/stores the lookup and returns it, and signed callbacks deliver it. There is
no source data in Ravn anymore that a label would describe, so the label described nothing.

## Decision

**Remove TLP entirely.** `ravn.intel.tlp` is deleted; `Request`, `LookupResult`, the API inputs
(`tlp` fields), the MCP tool parameters and `RAVN_DEFAULT_QUERY_TLP` are gone. Ravn fetches
and returns lookups; how far an answer may be shared is the bot's and the team's policy, applied
where the data actually lives.

## Consequences

- Simpler model and API: no label parsing, no `query_tlp` plumbing through engine, tasks and
  output.
- If a shared deployment ever needs marking again, that is a bot-side or schema-level decision
  and needs a new ADR — do not re-add TLP to the core by default.
- ADR-0006's access rule stands on its own: the bearer token is the only boundary.
