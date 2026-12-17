# API token management plan

Decision record: [ADR-0023](adr/0023-api-token-management.md). The API is open to whoever holds a
valid bearer token (ADR-0006): a token can do everything, there is no per-caller scoping.

## The model

```
RAVN_ADMIN_SECRET (managed secret, env or /run/secrets/ravn_admin_secret)
        │  bearer on POST/GET/DELETE /v1/tokens
        ▼
api_tokens table (SQLite, /data/ravn.sqlite3)
  access_key  TEXT PRIMARY KEY   "ravn_ak_" + 16 hex   — stable id, logged, revocable
  token_hash  TEXT               SHA-256 of the token — the token itself is never stored
  description TEXT               what this token is for, shown in GET /v1/tokens
  created_at / revoked_at / last_used_at  REAL (unix seconds)
        ▲
        │  bearer on every /v1 and /mcp call (plus the bootstrap RAVN_API_TOKEN)
        │
  token = "ravn_tok_" + 43 urlsafe chars — returned exactly once, at creation
```

## Lifecycle

| Action | Endpoint | Auth | Result |
|---|---|---|---|
| Generate | `POST /v1/tokens` `{"description": "slack-bot"}` | admin secret | `201 {access_key, token, description, created_at}` — token shown once |
| List | `GET /v1/tokens` | admin secret | access keys + description + timestamps, never the token |
| Revoke | `DELETE /v1/tokens/{access_key}` | admin secret | `204`; revoking twice is `204` again; unknown key is `404` |
| Use | any `/v1`, `/mcp` | `Authorization: Bearer <token>` | checked against `SHA-256(token)` in the table, `revoked_at IS NULL`; `last_used_at` updated |

Bootstrap: `RAVN_API_TOKEN` keeps working as a bearer token until it is unset, so existing
deployments do not break; it cannot manage tokens. Set `RAVN_ADMIN_SECRET` before the first
`POST /v1/tokens`; without it the token endpoints refuse every call (fail closed) and
`ravn --check` warns.

## Rules

1. **One token per bot, script or analyst**, with a description that says which. Never share a
   token; never put a token in a URL, a log or a config file that is committed.
2. **Rotate by revoke-and-reissue**: `POST /v1/tokens` for the replacement, hand it over, then
   `DELETE /v1/tokens/{old_access_key}`. Revocation is immediate — every request re-checks the
   store, there is no cache of valid tokens.
3. **The token is only ever seen once** (at creation, over TLS). Logs carry the `access_key`
   and description, never the token; the log redactor also scrubs configured secret values.
4. **The admin secret is a managed secret**: environment variable or
   `/run/secrets/ravn_admin_secret`, rotated like any managed credential. Anyone with it can
   mint tokens, so it is treated as root for this API.
5. **Audit**: create, revoke and authentication failures are logged at NOTICE with the
   access key and description. A periodic audit-log endpoint (who used which key when) is on
   TODO.md.

## Deliberately not in v1

- Token expiry and signed bot tokens / unique webhooks — planned step by step in
  [PLAN-TOKENIZATION.md](../PLAN-TOKENIZATION.md): credentials issued with the admin secret,
  a 0–365 day or forever time limit carried in the token (start date + registered days), signed
  with a central Ed25519 private key on issuance and verified with the public key on every
  request, plus a `/bot/*` query surface. Recorded as its own ADR when implemented.
- Scopes / per-token permissions — ADR-0006 says open access; changing that needs its own ADR.
- Rate limiting on `POST /v1/tokens` — deliberately not implemented (ADR-0025); the admin
  secret is the limit.
