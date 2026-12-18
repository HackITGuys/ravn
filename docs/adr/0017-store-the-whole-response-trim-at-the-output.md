# ADR-0017: store the entire original response; trim bloat only at the output

- **Status:** Accepted
- **Date:** 2026-12-15
- **Amends:** [ADR-0013](0013-standard-ioc-response.md) (what `data` carries)

## Context

Providers used to reduce the vendor response while *querying* — Shodan was asked with
`minify=True`, urlquery kept only the newest matching report out of a parsed model that ignored
every other field, c99 truncated bodies to 200–1000 characters before storing them. The
trimmed payload then flowed into the finding's `raw`, the stored `LookupResult`, the
per-provider SQLite cache and the Redis reply cache, so the bloat was removed everywhere,
including from the stored original response — the one place it might still have been wanted
(for re-analysis, export or debugging).

## Decision

1. **Providers store the entire original response in `Finding.raw`:** Shodan is queried with
   `minify=False`, urlquery and c99 keep the whole response body, MISP keeps the whole
   `restSearch` envelope, and every other provider keeps passing the full parsed JSON. The
   stored result, the per-provider cache and the Redis reply cache therefore all hold the
   original, untrimmed response.
2. **The trim moved to the output of the lookup functions** (`src/ravn/core/output.py`,
   `trim_data`, applied in `entry_of`): the `data` field of a `LookupEntry` — what
   `POST /v1/lookup/{function}`, every MCP tool and `GET /v1/results/{id}/json` return —
   is the stored payload capped at `MAX_DATA_DEPTH` (12) nesting levels, `MAX_DATA_ITEMS` (100)
   list items and object keys, and `MAX_DATA_STRING` (4096) characters per string; cut values
   carry a `…` marker. The finding behind the entry is untouched.
3. Facts, tags, links, verdict and score were always derived by the provider and are not
   affected; only the raw payload's size at the response boundary changes.

## Consequences

- API/MCP answers get slimmer exactly where bloat hurt (the response body), while
  `GET /v1/results/{id}` storage and both caches keep everything the source returned.
- The trim is one generic, documented rule instead of per-provider truncation scattered
  through the query path; a provider that wants a specific field kept in `data` puts it in
  `facts`/`tags`/`links`, which are never trimmed.
- `data` remains untrusted source data; the caps are a size bound, not a sanitiser.
