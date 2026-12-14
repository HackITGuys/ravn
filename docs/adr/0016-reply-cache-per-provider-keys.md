# ADR-0016: the reply cache stores one key per provider, not one blob per reply

- **Status:** Accepted
- **Date:** 2026-12-15
- **Amends:** [ADR-0014](0014-redis-reply-cache.md) (key layout only)

## Context

ADR-0014 stored one whole reply — every finding of every provider for one indicator — as one
JSON blob under `<prefix>:reply:<kind>:<function>:<ioc type>:<ioc value>`. A lookup with ten
sources read and wrote one giant value, and the hash index pointed at that single key, so
"which provider answered what" could only be answered by parsing the whole blob.

## Decision

1. **One key per provider that was queried or answered:**
   `<prefix>:reply:<kind>:<function>:<ioc type>:<ioc value>:<provider>` holds the JSON
   list of that provider's findings of the reply, with the reply's Redis expiry as its TTL.
2. **The reply key itself is the manifest:** a Redis *list* of the provider names in lookup
   order (not a set, so a read reassembles the reply in the order the providers were asked).
   `get_reply` resolves the manifest with one `LRANGE` and reads all provider keys in one
   `MGET`. A reply whose manifest is gone, or whose provider keys have all expired, is a miss.
   `set_reply` rebuilds the manifest (`DELETE` then `RPUSH` per provider), so re-storing a
   reply never duplicates entries.
3. **The hash lookup index now holds provider keys** (`<prefix>:idx:<hash type>:<hash
   value>` is a set of `<reply key>:<provider>` keys), so `indexed_replies` reads exactly the
   providers that mentioned the hash, one key each.
4. TTLs, the `no_cache` override, scan exclusion and outage degradation are unchanged from
   ADR-0014.

## Consequences

- No giant blob is read or written; a reply of N providers costs N small keys and one small
  manifest instead of one N-times-larger value, and a single provider's entry can be
  inspected or refreshed on its own.
- Reply order in the reassembled findings is the lookup order (manifest list), matching the
  previous blob's order for the normal case where each provider's findings are contiguous.
- `ReplyCache` exposes `provider_key(reply_key, provider)` and `get_findings(key)` for
  single-provider reads; the engine's call sites are unchanged.
