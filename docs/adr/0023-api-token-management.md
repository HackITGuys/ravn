# ADR-0023: API token management — a managed admin secret generates and revokes bearer tokens

- **Status:** Accepted
- **Date:** 2026-12-16
- **Plan:** [docs/api-tokens.md](../api-tokens.md)

## Context

Until now a single static `RAVN_API_TOKEN` guarded every `/v1` and `/mcp` call (ADR-0006: whoever holds it can do everything). A static shared token cannot be rotated per caller, cannot be attributed, and cannot be revoked without restarting every client. Ravn needs many bearer tokens — one per bot, script or analyst — with a description of what each is for, and a way to revoke them.

## Decision

1. **A managed administrator secret** — `RAVN_ADMIN_SECRET` (environment or `/run/secrets/ravn_admin_secret`; redacted from logs like every secret) — is the only credential that may manage tokens. It is used as the bearer token on the token endpoints.
2. **Token management endpoints** (admin secret required):

   - `POST /v1/tokens` `{"description": "…"}` → `201` with `{"access_key", "token", "description", "created_at"}`. The `token` is shown **once**.
   - `GET /v1/tokens` → the registered access keys with description, created/revoked/last-used timestamps. Never the token.
   - `DELETE /v1/tokens/{access_key}` → revoke (idempotent).
3. **Token format:** `access_key = "ravn_ak_" + 16 hex chars` (the stable id, used in logs and revocation), `token = "ravn_tok_" + 43 urlsafe chars` (the bearer credential). Only `SHA-256(token)` is stored, in the `api_tokens` table with description, `created_at`, `revoked_at`, `last_used_at`.
4. **Bearer authentication** on `/v1` and `/mcp` accepts either the bootstrap `RAVN_API_TOKEN` (kept for backward compatibility and as the initial way in) or any non-revoked token whose hash matches. Revocation is immediate: every request re-checks the store. `last_used_at` is updated on use.
5. **Everything is logged at NOTICE** (create/revoke/auth-failure), with the access key and description, never the token.

## Consequences

- The token is the boundary (ADR-0006 unchanged: no per-caller scoping; a token can do everything).
- Losing the admin secret means rotating it via the environment/secrets — same operational property as `RAVN_API_TOKEN` today, documented in the plan.
- Token expiry is deliberately not in v1; it is a follow-up in `docs/api-tokens.md` (optional `expires_at`).
- The old provider credentials (`RAVN_<PROVIDER>_API_KEY`) disappear with ADR-0022; bots keep their own keys.
