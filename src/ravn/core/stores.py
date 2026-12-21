"""The lookup cache: one cached entry per (function, provider, indicator), keyed by value.

Only individual lookups are cached (ADR-0025): the answer for one indicator — an IP, a CIDR
block, a hash, a domain name/FQDN, a URL, … — is stored under
`"<lookup>|<provider or *>|<ioc type>|<normalised value>"`, so a recently queried question is
answered from the cache instead of running the lookup again. The provider scope (ADR-0030)
keeps a single-provider answer apart from the combined fan-out for the same indicator.
Whole responses and task documents are deliberately **not** cached, but every cached entry
carries its `result_id` so a caller can retrieve it later with `get_by_id`.
"""

from __future__ import annotations

import time
from datetime import timedelta

from ravn.core.db import Database
from ravn.core.models import IoC, LookupResult


def cache_key(lookup: str, ioc: IoC, provider: str | None = None) -> str:
    """The cache key of one indicator under one lookup function, optionally one provider only."""
    return f"{lookup}|{provider or '*'}|{ioc.type.value}|{ioc.value}"


class LookupCache:
    """The `lookup_cache` table: per-indicator lookup answers with a retention TTL."""

    def __init__(self, db: Database, retention: timedelta) -> None:
        self._db = db
        self._retention = retention

    async def get(self, lookup: str, ioc: IoC, provider: str | None = None) -> LookupResult | None:
        """The cached answer for this indicator, or None when absent or expired."""
        key = cache_key(lookup, ioc, provider)
        row = await self._db.fetchone(
            "SELECT payload, created_at FROM lookup_cache WHERE key = ?",
            (key,),
        )
        if row is None:
            return None
        if self._expired(float(row["created_at"])):
            await self._db.execute("DELETE FROM lookup_cache WHERE key = ?", (key,))
            return None
        return LookupResult.model_validate_json(row["payload"])

    async def put(self, result: LookupResult) -> None:
        """Cache one lookup answer under its (function, provider scope, indicator) key."""
        await self._db.execute(
            "INSERT OR REPLACE INTO lookup_cache (key, result_id, created_at, payload)"
            " VALUES (?, ?, ?, ?)",
            (
                cache_key(result.lookup, result.ioc, result.request.provider),
                result.id,
                time.time(),
                result.model_dump_json(),
            ),
        )

    async def get_by_id(self, result_id: str) -> LookupResult | None:
        """The cached answer with this result id, or None when absent or expired."""
        row = await self._db.fetchone(
            "SELECT payload, created_at FROM lookup_cache WHERE result_id = ?",
            (result_id,),
        )
        if row is None:
            return None
        if self._expired(float(row["created_at"])):
            await self._db.execute("DELETE FROM lookup_cache WHERE result_id = ?", (result_id,))
            return None
        return LookupResult.model_validate_json(row["payload"])

    async def purge(self) -> None:
        """Drop expired cache entries."""
        cutoff = time.time() - self._retention.total_seconds()
        await self._db.execute("DELETE FROM lookup_cache WHERE created_at < ?", (cutoff,))

    def _expired(self, created_at: float) -> bool:
        return created_at < time.time() - self._retention.total_seconds()
