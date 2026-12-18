# ADR-0026: Signed bot credentials — Ed25519-signed bearer tokens and unique webhook URLs issued with the admin secret

- **Status:** Accepted
- **Date:** 2026-12-17
- **Plan:** [PLAN-TOKENIZATION.md](../../PLAN-TOKENIZATION.md)
- **Amends:** [ADR-0023](0023-api-token-management.md) (token expiry is no longer "not in v1" for bot credentials), [ADR-0025](0025-fire-and-forget-bots-lookup-cache.md) (the bot surface this secures)

## Context

ADR-0023 gave Ravn managed bearer tokens (`ravn_tok_…`, SHA-256 at rest, revocable) behind
`RAVN_ADMIN_SECRET`, but with no expiry and no asymmetric verification: anyone who sees a
token can use it, and verification needs the shared store. Bots deserve better: the owner wants
to issue each bot either a bearer token or a unique webhook URL, centrally, with a central
private/public key pair signing on issuance and verifying on every request, and a lifetime of
0–365 days or forever.

## Decision

1. **A central Ed25519 key pair** (`src/ravn/core/keys.py`). The private key is the managed
   secret `RAVN_BOT_SIGNING_KEY` (PEM, env or `/run/secrets/ravn_bot_signing_key`); when unset,
   one is generated once and persisted under `RAVN_DATA_DIR/bot_signing_key.pem` (0600) with a
   WARNING, so restarts keep verifying what they issued. The public half is open at
   `GET /v1/bot/jwks` (JWKS: `kty=OKP`, `crv=Ed25519`, `kid`, `x`); `kid` = first 8 hex of
   SHA-256 over the raw public key. `cryptography` is a direct dependency (PURL in `uv.lock`,
   ADR-0021).
2. **Bot bearer tokens** are `ravn_bt_<base64url(claims)>.<base64url(ed25519 sig)>` with the
   claims stored in the token itself: `{kid, sub, description, iat, days, scope: "bot"}` —
   `iat` is the start date, `days` the registered number of days (1–365, or null = forever), so
   expiry is `iat + days*86400` checked at verification. `days = 0` is rejected at issuance
   (a born-expired token is useless). The signature covers the exact claim bytes, so any holder
   of the public key can verify offline; the token is shown once and only SHA-256 of it is
   stored.
3. **Unique webhook URLs** are `/bot/hook/<wh_id>.<base64url(sig)>` with
   `sig = ed25519_sign("hook:<wh_id>:<exp>")` (`exp` = absolute expiry unix s, or `never`).
   The URL itself is the credential: no bearer header needed. Verification = signature under
   the public key + embedded expiry + revocation registry.
4. **Issuance is central and admin-gated** (fail closed when `RAVN_ADMIN_SECRET` is unset):
   `POST /v1/bot/tokens` and `POST /v1/bot/webhooks` (both take `{description, days}`),
   `GET /v1/bot/credentials`, `DELETE /v1/bot/credentials/{id}`. The `bot_credentials` table
   (schema v6) mirrors `start_date` + `registered_days` for listing/audit and carries
   `revoked_at` — signed credentials are stateless, so revocation is this registry, checked on
   every request (immediate, like ADR-0023). Only hashes are stored, never a token or signature.
5. **The `/bot/*` query surface** mirrors the REST one for bots with the same engine, lookup
   cache and fire-and-forget semantics (ADR-0025): `GET /bot/lookups`, `POST /bot/lookup/{function}`,
   the per-type shortcuts `POST /bot/ip|domain|url|hash|vulnerability`, `POST /bot/tasks`, and
   `POST /bot/hook/{credential}` (webhook-authenticated). Signed bot tokens also authenticate
   `/v1` and `/mcp`; the bootstrap `RAVN_API_TOKEN` and ADR-0023 tokens keep working.
6. **No rate limiting** (unchanged, ADR-0025); issuance is limited by the admin secret.
   Issuance, revocation, verification failures and webhook use are logged at NOTICE with the
   credential id — never the token or signature — to stdout/stderr (ADR-0025).

## Consequences

- Verification needs no secret on the verifier side: bots and proxies can check tokens with
  the JWKS endpoint. Losing the private key means rotating `RAVN_BOT_SIGNING_KEY` and
  re-issuing; old credentials then fail verification (fail closed).
- A local pod without `RAVN_BOT_SIGNING_KEY` gets an auto-generated persisted key — fine for a
  non-exposed deployment, but production should set the secret explicitly.
- Revocation is a DB check per request (same cost profile as ADR-0023's token check).
- ADR-0023's "token expiry deliberately not in v1" note is superseded for bot credentials; the
  opaque `ravn_tok_…` tokens stay non-expiring until a separate change.
