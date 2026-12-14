# ADR-0015: the task event log lives in Redis, with SQLite as the fallback

- **Status:** Accepted
- **Date:** 2026-12-15
- **Amends:** [ADR-0010](0010-async-tasks-and-subscribers.md) (which introduced the event log in SQLite)

## Context

The event log of a task (`GET /v1/tasks/{id}/events`, ADR-0010) was a `task_events` table in
the one SQLite database: one row per event with a per-task `seq`. That made the log local to
one process's `/data` volume and every append a SQLite write on the shared connection. ADR-0014
already put the reply cache in Redis and operators run Redis anyway, so the event log — the
other append-heavy, read-by-cursor structure — belongs next to it. But not every deployment
runs Redis, and losing the event log there was not acceptable.

## Decision

1. **Two backends, one interface** (`src/ravn/core/events.py`, the `EventStore` protocol):
   - `EventLog` — the primary backend when `RAVN_REDIS_URL` is set. One Redis list per task
     under `<RAVN_REDIS_KEY_PREFIX>:events:<task id>` holds the events in order; `RPUSH`
     appends one JSON entry and returns the new length, which *is* the event's `seq`, so
     `seq` is the list position and the `after` cursor maps straight onto `LRANGE`.
   - `SqliteEventLog` — the fallback when Redis is not configured: the `task_events` table,
     one row per event with a per-task `seq`, exactly the pre-Redis storage.
   `TaskStore` picks one at construction: Redis when it has an `EventLog`, else SQLite.
2. **TTL:** every Redis append refreshes the list key's expiry to the event retention
   (`RAVN_RESULT_RETENTION`, 24 h by default), so an abandoned log disappears on its own.
   Housekeeping drops the log of a task when it purges the task, on either backend; the
   SQLite backend additionally deletes rows older than the event retention.
3. **One Redis client is shared** by the reply cache and the event log
   (`build_services` in `src/ravn/services.py`), so one `RAVN_REDIS_URL` covers both.
4. **Degradation follows ADR-0014:** a Redis *outage* (with Redis configured) never fails a
   task — a failed append is logged at WARNING and lost, a failed read answers an empty
   page, and the in-process wakeup that drives the long-poll still fires. The backend is
   chosen once at startup, not per call, so `seq` never splits across two stores. Without
   `RAVN_REDIS_URL` the SQLite fallback is used: the log is persisted, but local to the
   process's `/data` volume; `ravn --check` and the startup log say which backend is active.
5. **Tasks themselves stay in SQLite** (`tasks` table) on both backends.

## Consequences

- `TaskStore` takes an `EventLog | None`; `TaskRunner` and the API are unchanged — same
  `seq`/`after`/`limit` semantics, same long-poll, on either backend.
- With Redis the event log survives restarts and a multi-replica deployment would share it;
  without Redis it behaves exactly as before this ADR.
- Tests use an in-memory `FakeRedis` with list support for the Redis path and plain SQLite
  for the fallback; no test needs a server.
