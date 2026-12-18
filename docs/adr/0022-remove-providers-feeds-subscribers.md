# ADR-0022: Remove providers, feeds and subscribers; bot applications own them; per-call callback URL becomes a shared secret

- **Status:** Accepted
- **Date:** 2026-12-16
- **Supersedes:** ADR-0003 (SDK policy — no in-process sources left), ADR-0004/0005 (STIX/TAXII/MISP store and feeds), ADR-0009 (scan endpoint family — no in-process submission left), ADR-0010/0018/0020 (subscribers and alerting sinks), ADR-0011 (scan kind — folded into tasks), ADR-0013/0017/0019 (per-service entries — there are no in-process services), ADR-0014/0016 (reply cache)

## Context

Ravn grew an in-process provider layer (26 sources), feed ingestion (TAXII/MISP) and a subscriber fan-out (log/spool/webhook/chat sinks). That made Ravn the integration hub: every new source or sink was a code change in this repository. The team wants the opposite: Ravn should be the stable API core, and external **bot applications** should own sources, feeds and alerting.

## Decision

1. **Remove `src/ravn/providers/`, `src/ravn/intel/` (except TLP), `feeds.yaml`, `src/ravn/core/subscribers.py` + `alerts.py`, the provider cache, rate limiter and reply cache.** Ravn no longer calls any external source itself and no longer ingests feeds. What remains: the HTTP API, IoC recognition, lookup functions as a declarative catalogue, asynchronous tasks with their event log, result storage, and the MCP endpoint.
2. **Bots are the integration points.** A bot calls Ravn's API and registers, **for every call**, a `callback_url` (https only). Ravn converts that registration into a **shared secret**:

   `callback_secret = HMAC-SHA256(RAVN_CALLBACK_MASTER_SECRET, "<callback_url>|<task_id>")` (hex)

   The master secret is a managed secret (environment or `/run/secrets/ravn_callback_master_secret`), never stored with the task. The derived secret is returned to the caller **once**, in the 202/200 response as `callback_secret`; only its SHA-256 hash is stored on the task. Because the secret is derived from the URL and the call, it is bound to that registration and can be re-derived by nobody but Ravn and the holder of the master secret.
3. **Delivery is signed.** When the call's work reaches a final state, Ravn POSTs the JSON document (the task document, or the lookup response) to the `callback_url` with:

   - `X-Ravn-Timestamp: <unix seconds>`
   - `X-Ravn-Signature: v1=<HMAC-SHA256(callback_secret, "<timestamp>.<raw body>")>`

   The bot verifies with `hmac.compare_digest` (see `ravn.core.callbacks.verify_signature` for the reference implementation and `docs/bots.md` for the contract). Delivery is retried once after 5 s; a failed delivery is logged and never fails the task. Ravn never follows redirects and never sends credentials in the URL.
4. **The scan endpoint family is removed.** Scanning existed to submit to providers; with bots owning sources, submission is the bot's business. `POST /v1/scan/{function}` and `kind: scan` are gone; `POST /v1/tasks` and `POST /v1/lookup/{function}` accept the optional `callback_url`.
5. **Lookup responses are slim**: the recognized indicators with their result ids, verdict `unknown` (no in-process source judges anymore) and the query TLP. Bots enrich the indicators they receive via callback and may store their findings back through the API later.

## Consequences

- The lock file loses the vendor SDKs; images shrink; ADR-0021's PURL inventory gets smaller.
- TLP stays as the label of a query and of a result; the OPSEC scan-refusal rule disappears with scans.
- Redis remains, but only for the task event log (ADR-0015); the reply cache is gone.
- Access control moves from a single static token to managed API tokens (ADR-0023).
- Bots must implement the signature verification; `docs/bots.md` is the contract, and a reference verifier ships in `ravn.core.callbacks`.
