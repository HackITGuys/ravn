# ADR-0011: A scan is a task, and every task and target carries a UUIDv4

- **Status:** Accepted
- **Date:** 2026-12-11
- **Amends:** [ADR-0009](0009-endpoint-families.md) (the scan endpoint answered inline), [ADR-0010](0010-async-tasks-and-subscribers.md) (tasks were named but their targets were numbered)
- **Does not change:** [ADR-0006](0006-open-access.md) (no access control)

## Context

[ADR-0009](0009-endpoint-families.md) made `POST /v1/scan/{function}` answer synchronously: it
ran the lookup pass, submitted when nothing was found, and returned the assembled result. That
left two gaps.

The first is visibility. A scan is the one kind of work whose interesting part happens
elsewhere: urlscan answers a submission with an id, not a verdict. The response said so, but
there was nowhere to look afterwards — the scan was invisible in `GET /v1/tasks`, so a caller
had no single list of outstanding work and no event log to follow. The only way to see a scan
finish was to keep the HTTP response.

The second is identity. A task was identified by a UUIDv4, but the indicators inside it were
identified by their position: `index: 0`, `index: 1`, `index: 2` in every `target_started` and
`target_finished` event. That is a number that means nothing outside the array it indexes, it
shifts if the target list is ever rebuilt, and a subscriber reading events has to fetch the task
document to learn which indicator `index: 33` was.

## Decision

1. **`POST /v1/scan/{function}` creates a task.** It answers `202` with the task document, whose
   id is a UUIDv4, and the scan appears in `GET /v1/tasks` beside every bulk task. `kind` is
   `scan` for a scan and `bulk` for a text task, so a caller can tell them apart without guessing
   from the shape.
2. **A scan task finishes when the submission is accepted.** Ravn does not poll the vendor for
   the finished scan. The finding carries the vendor's own scan id and a link to its result
   page, and chasing that is the caller's decision. Holding a task open for a vendor's queue
   would make Ravn's task lifetime depend on somebody else's backlog.
3. **Validation happens before the task exists.** An unknown function is a 404, an indicator the
   function does not accept is a 422, and a query at TLP:AMBER or higher is a 403 — all on the
   request. A task that exists is a task that can make progress.
4. **Every task and every target is identified by a UUIDv4.** `Job.id` was already UUIDv4;
   `Target.id` is new. Events refer to `target_id` and the numeric `index` is gone, so an event
   is self-describing and stays valid whatever happens to the list.
5. **The event log is where a finished scan is published.** `target_finished` carries the result
   id, and `finished` closes the task; a configured subscriber receives the same document it
   receives for a bulk task. There is no separate scan-notification channel.
6. **A scan takes one indicator.** The lookup endpoint still expands a CIDR block or a range into
   several targets; a scan does not, because a scan submits one thing.

## Consequences

- **Breaking change for `/v1/scan/{function}`.** It returned `200` with a `LookupOutput` and now
  returns `202` with a task. A caller that wants the result reads `GET /v1/tasks/{id}` and then
  `GET /v1/results/{id}/{fmt}`. `GET /v1/scan/{function}` is unchanged.
- **`POST /v1/lookup/{function}` stays synchronous.** A lookup is bounded by provider timeouts
  and is the common case; making it asynchronous would cost every caller a poll for no gain.
- **The task document changes shape.** `targets[].id` is new and `targets[].index` never existed
  publicly, but event payloads lose `index` and gain `target_id`, so anything that consumed
  events needs one change. The event log is new in this release, so nothing outside this repo
  can depend on it yet.
- **A scan's result is stored like any other.** `GET /v1/results/{id}/stix` and `…/misp` work on
  it unchanged, and the `request.kind` field records that it came from a scan.
- **`LookupInput` gains a sibling.** `ScanInput` adds `subscribers`, so a scan can be published;
  a lookup deliberately does not accept the field, because it publishes nothing.
- **Requirements:** FR-IF-03 and FR-ENG-11 are rewritten and FR-ENG-13 is new (identity). FR-TLP-08
  keeps its wording: the refusal still happens before anything runs, now before a task exists.
