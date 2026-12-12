# ADR-0010: Asynchronous tasks with an event log and configured subscribers

- **Status:** Accepted
- **Date:** 2026-12-11
- **Depends on:** [ADR-0009](0009-endpoint-families.md) (a task is not a lookup)
- **Does not change:** [ADR-0006](0006-open-access.md) (everyone with the token sees every task)

## Context

`POST /v1/extract` enriched every indicator in a block of text inside one HTTP request. That worked for five indicators and failed for twenty: the request is bounded by the slowest source, and a client that gives up at thirty seconds loses results that the server has already paid for. [ADR-0008](0008-remove-chat-interfaces.md) recorded long-running jobs as missing for exactly this reason, and the ack-then-collect step it removed with the chat interfaces had left nothing in its place.

The first attempt at a notification field was a webhook URL sent in the request body. That is a caller-supplied fetch target, which `NFR-SEC-02` and the provider allowlist exist to prevent: it would turn the API into an SSRF relay against the internal network. A URL chosen by the caller is the wrong shape, whatever it is used for.

## Decision

1. **A task is asynchronous and has an id.** `POST /v1/tasks` takes a block of text, plans one lookup per indicator, returns `202` with a UUIDv4, and runs the lookups in the background. The text-to-function mapping is the one from ADR-0009: whatever a function accepts is enriched, and anything else is reported as unsupported rather than failing the task.
2. **The task is a document, readable while it runs.** `GET /v1/tasks` lists the open ones (`?state=` widens it), and `GET /v1/tasks/{id}` returns the task with per-indicator state and, once a lookup finishes, the id of the result it produced.
3. **Every step is appended to an event log.** `task_events` holds an ordered, append-only record (`queued`, `started`, `target_started`, `target_finished`, `finished`, `failed`). `GET /v1/tasks/{id}/events?after=N&wait=S` replays from a cursor and long-polls for new events when `wait` is given.
4. **Subscribers are configured sinks, never caller-supplied addresses.** `config/subscribers.yaml` names each destination and its kind: `log` (one NOTICE line), `spool` (one JSON line appended to a file) or `webhook` (a POST to an `https://` URL fixed in that file). A request names subscribers by name — `{"subscribers": ["siem"]}` — and an unknown name is a 422.
5. **Publication happens once, when the task reaches a final state.** The payload is the task document. A sink that fails is logged and skipped; it never fails the task.
6. **Both tables are purged on the same schedule as results.** `RAVN_RESULT_RETENTION` (24 h) bounds tasks and their events, so the database does not grow with every bulk request.
7. **Concurrency is capped** at three lookups at a time per task, so a bulk request cannot exhaust a source's quota in one burst.

## Consequences

- **The caller owns the polling loop.** There is no push to the requester unless it was configured as a subscriber. This is deliberate: a subscriber is an integration an operator set up, not something a request can invent.
- **Results survive the client.** Every lookup stores its `LookupResult` under its own id, so `GET /v1/results/{id}/{fmt}` works after a caller has stopped polling, for as long as the retention window lasts.
- **A task is not durable work.** It runs in the process that accepted it: restart Ravn and an open task stays `running` forever. That is accepted for v0.1 because tasks are minutes long at most and the ids are meant to be polled, not archived. A worker queue is a new ADR.
- **Long-poll is the stream for now.** `wait` polls a wakeup event, capped by `RAVN_EVENT_WAIT_MAX_SECONDS`. A WebSocket endpoint can replay the same log without changing storage; that is on the TODO list, not in this change.
- **The event log is the integration point.** The spool sink exists so that a log shipper can watch a file rather than talk to Ravn, which keeps the API free of vendor-specific payloads.
- **No new dependency.** Tasks, events and sinks are SQLite rows plus `asyncio`; there is no broker, no queue library and no scheduler.
- **`RAVN_EXTRACT_MAX_IOCS` becomes `RAVN_TASK_MAX_IOCS`**, and the per-lookup timeout `RAVN_TASK_TIMEOUT_SECONDS` becomes `RAVN_LOOKUP_TIMEOUT_SECONDS`, because it is a lookup timeout that a task inherits.
