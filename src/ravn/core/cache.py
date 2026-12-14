"""Caches (FR-ENG-08, FR-ENG-14). Keys never include the user.

- `Cache` is the per-provider TTL cache in SQLite: one finding per (provider, IoC, params).
- `ReplyCache` is the persistent reply cache in Redis (ADR-0014): one whole reply — the set
  of findings a lookup function produced for one indicator — per (kind, function, IoC).
  Every hash a source reported in a stored reply (`related_hashes`) is added to an index
  (`<prefix>:idx:<hash type>:<hash value>`), a Redis set of reply keys, so a hash that was
  only ever *seen in* a reply can still be answered from the cache.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Iterable, Mapping
from datetime import timedelta
from typing import Any

from redis.asyncio import Redis

from ravn.core.db import Database
from ravn.core.models import HASH_TYPES, Finding, IoC
from ravn.logging import get_logger

log = get_logger(__name__)


class Cache:
    def __init__(self, db: Database) -> None:
        self._db = db
        self.hits = 0
        self.misses = 0

    @staticmethod
    def key(provider: str, ioc: IoC, params: Mapping[str, Any]) -> str:
        material = json.dumps([provider, ioc.type, ioc.value, params], sort_keys=True, default=str)
        return hashlib.sha256(material.encode()).hexdigest()

    async def get(self, key: str) -> Finding | None:
        row = await self._db.fetchone("SELECT value, expires_at FROM cache WHERE key = ?", (key,))
        if row is None or row["expires_at"] < time.time():
            self.misses += 1
            return None
        self.hits += 1
        return Finding.model_validate_json(row["value"])

    async def set(self, key: str, finding: Finding, ttl: timedelta) -> None:
        if ttl.total_seconds() <= 0:
            return
        await self._db.execute(
            "INSERT OR REPLACE INTO cache (key, value, expires_at) VALUES (?, ?, ?)",
            (key, finding.model_dump_json(), time.time() + ttl.total_seconds()),
        )

    async def purge_expired(self) -> None:
        await self._db.execute("DELETE FROM cache WHERE expires_at < ?", (time.time(),))

    @property
    def hit_rate(self) -> float | None:
        total = self.hits + self.misses
        return self.hits / total if total else None


def _text(value: Any) -> str:
    return value.decode() if isinstance(value, bytes) else str(value)


class ReplyCache:
    """The persistent reply cache in Redis (ADR-0014, FR-ENG-14).

    One entry per (kind, function, IoC): the JSON list of findings the function produced,
    with a Redis expiry as its TTL. Hash values found in a stored reply are added to the
    index set of that hash, so `indexed_replies` can answer a hash lookup from replies that
    merely mentioned the hash. A Redis outage degrades to cache misses, never to failed
    lookups.
    """

    def __init__(self, client: Redis, *, prefix: str = "ravn") -> None:
        self._redis = client
        self._prefix = prefix
        self.hits = 0
        self.misses = 0

    def reply_key(self, kind: str, function: str, ioc: IoC) -> str:
        """The key one reply is cached under: the function and the IoC identifier."""
        return f"{self._prefix}:reply:{kind}:{function}:{ioc.type}:{ioc.value}"

    def _index_key(self, ioc: IoC) -> str:
        return f"{self._prefix}:idx:{ioc.type}:{ioc.value}"

    async def get_reply(self, key: str) -> list[Finding] | None:
        """The cached findings of one reply, or None on a miss or a cache outage."""
        try:
            raw = await self._redis.get(key)
        except Exception:
            log.warning("reply cache read failed; treating it as a miss", exc_info=True)
            self.misses += 1
            return None
        if raw is None:
            self.misses += 1
            return None
        try:
            findings = [Finding.model_validate(item) for item in json.loads(_text(raw))]
        except ValueError:
            log.warning("reply cache entry is unreadable; treating it as a miss", exc_info=True)
            self.misses += 1
            return None
        self.hits += 1
        return findings

    async def set_reply(
        self,
        key: str,
        findings: list[Finding],
        ttl: timedelta,
        index: Iterable[IoC] = (),
    ) -> None:
        """Cache one reply for `ttl` and index every hash in `index` to this reply's key."""
        seconds = int(ttl.total_seconds())
        if seconds <= 0:
            return
        payload = json.dumps([finding.model_dump(mode="json") for finding in findings])
        try:
            await self._redis.set(key, payload, ex=seconds)
            for ioc in index:
                index_key = self._index_key(ioc)
                await self._redis.sadd(index_key, key)
                await self._redis.expire(index_key, seconds)
        except Exception:
            log.warning("reply cache write failed; the reply is not cached", exc_info=True)

    async def indexed_replies(self, ioc: IoC) -> list[Finding]:
        """Findings of every cached reply that mentioned this hash value.

        Only hash indicators have an index. Expired reply keys simply miss; the merged list
        keeps one finding per (provider, status, verdict, score).
        """
        if ioc.type not in HASH_TYPES:
            return []
        try:
            members = await self._redis.smembers(self._index_key(ioc))
        except Exception:
            log.warning("reply cache index read failed; treating it as a miss", exc_info=True)
            return []
        findings: list[Finding] = []
        seen_keys: set[str] = set()
        seen_findings: set[tuple[str, str, str, int | None]] = set()
        for member in sorted(_text(item) for item in members):
            if member in seen_keys:
                continue
            seen_keys.add(member)
            cached = await self.get_reply(member)
            if cached is None:
                continue
            for finding in cached:
                signature = (finding.provider, finding.status, finding.verdict, finding.score)
                if signature in seen_findings:
                    continue
                seen_findings.add(signature)
                findings.append(finding)
        return findings

    async def ping(self) -> bool:
        """Whether Redis answers right now; False on an outage (lookups degrade to misses)."""
        try:
            return bool(await self._redis.ping())
        except Exception:
            log.warning("reply cache ping failed", exc_info=True)
            return False

    async def aclose(self) -> None:
        try:
            await self._redis.aclose()
        except Exception:
            log.warning("closing the reply cache client failed", exc_info=True)

    @property
    def hit_rate(self) -> float | None:
        total = self.hits + self.misses
        return self.hits / total if total else None
