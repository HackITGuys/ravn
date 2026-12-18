# ADR-0014: a persistent reply cache in Redis, keyed by indicator, with a hash lookup index

- **Status:** Accepted
- **Date:** 2026-12-14

## Context

Ravn had one cache: per-provider findings in the SQLite `cache` table (FR-ENG-08), keyed by
provider + IoC + params with each provider's own TTL. That cache is per process-local state in
`/data`, it dies with the container unless the volume is mounted, and a cache hit still costs
one row read per provider. Operators run Redis anyway, and the common case — "what do we
already know about this indicator?" — is a whole *reply* (the set of findings one lookup
function produced for one indicator), not a single finding. Hashes are the pivot of that
question: sources report a file's MD5/SHA1/SHA256 side by side, so one hash should return the
cached set of scans of the file it belongs to.

## Decision

1. **Redis is the reply cache** (`ReplyCache`, `src/ravn/core/cache.py`), enabled by
   `RAVN_REDIS_URL` (`redis://`/`rediss://`). Unset: no reply cache; the per-provider SQLite
   cache keeps working unchanged. One entry per lookup reply under
   `<RAVN_REDIS_KEY_PREFIX>:reply:lookup:<function>:<ioc type>:<ioc value>` — the key is the
   function plus the IoC identifier, so one MD5 hash returns its cached set of scans, and the
   cache survives restarts.
2. **TTLs:** a reply with at least one `ok`/`not_found` finding is cached for `RAVN_CACHE_TTL`
   (default **72 h**). A failed lookup (no source answered) is cached for `RAVN_CACHE_ERROR_TTL`
   (default **5 m**) — much less, so a source that comes back is re-asked soon. Redis key
   expiry is the TTL, so housekeeping does not purge these keys.
3. **The lookup index:** every hash a source reported in a stored reply (`related_hashes`) is
   added to `<prefix>:idx:<hash type>:<hash value>`, a Redis set of reply keys with the same
   expiry. A hash lookup that misses its own reply key is answered from the index — replies
   that merely mentioned the hash — with the findings retargeted to the queried hash and
   marked `cached: true`.
4. **Scans are never reply-cached** (ADR-0010/0011): a scan may submit, and submitting must
   always go out.
5. **The override:** every lookup function takes `no_cache: true` (REST body, MCP tool
   argument), mapped to `Request.use_cache = false`. Such a call bypasses the caches — nothing
   is read from them and nothing is written to them, so the sources are asked again and a
   failure cannot overwrite a good cached reply.
6. **Failure handling:** a Redis outage degrades to cache misses (logged at WARNING), never to
   failed lookups. Keys never include the caller, so everyone shares the cache (ADR-0006).

## Consequences

- `redis` (redis-py, Apache-2.0) is a new runtime dependency; it is not a source SDK, so
  `docs/providers.md` does not list it.
- The engine checks the reply cache before fanning out to providers and stores the reply after;
  on a hit the findings are marked `cached: true` and still stored as a fresh `LookupResult`,
  so export by result id works for cache hits too.
- The in-memory sibling-hash aliases (`Engine._hash_aliases`) stay as the within-process fast
  path; the Redis index is what makes the same mapping persistent.
- Operators who do not set `RAVN_REDIS_URL` see no behaviour change beyond the `no_cache` flag.
