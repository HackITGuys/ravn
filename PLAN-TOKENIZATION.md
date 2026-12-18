# PLAN-TOKENIZATION: signed bot access — bearer tokens and unique webhooks

Step-by-step plan for the bot-access tokenization items. Related records:
[ADR-0023](docs/adr/0023-api-token-management.md) (current token management),
[ADR-0025](docs/adr/0025-fire-and-forget-bots-lookup-cache.md) (fire-and-forget bot model),
[docs/api-tokens.md](docs/api-tokens.md), [docs/bots.md](docs/bots.md).
Status of each step: `[ ]` open, `[x]` done. When a step lands, tick it in the same commit.

## Goal

Bots get access to Ravn in two ways, both issued centrally by the owner through the existing
shared admin secret (`RAVN_ADMIN_SECRET`, already set in `.env` / `/run/secrets`):

1. **Bearer tokens** — a signed token a bot sends as `Authorization: Bearer …` on `/v1` and
   `/bot/*` calls (in addition to the existing ADR-0023 tokens).
2. **Unique webhooks** — a capability URL per bot (`/bot/hook/<id>.<sig>`) the bot calls to ask
   a question; no header secret needed because the URL itself is unguessable and signed.

Every issued credential carries a **time limit of 1–365 days, or forever** (`days: null`;
`days: 0` is rejected at issuance as a 422 — a born-expired credential is useless), and every
token and webhook is **signed with a central private key on issuance and verified with the
central public key on every request**. Implemented — see [ADR-0026](docs/adr/0026-signed-bot-credentials.md).

## Design decisions (decided up front, so the steps are mechanical)

| Question | Decision |
|---|---|
| Key pair | **ML-DSA-65 (Dilithium, NIST FIPS 204)** via `cryptography` (promoted to a direct dependency, PURL `pkg:pypi/cryptography`, ADR-0021). Note: ML-KEM/Kyber (FIPS 203) is a key-encapsulation mechanism — it encrypts but cannot sign — so the PQ *signature* standard ML-DSA is used instead (ADR-0027) |
| Where the keys live | Private key: managed secret `RAVN_BOT_SIGNING_KEY` (env or `/run/secrets/ravn_bot_signing_key`), generated once with `cryptography` and rotated like `RAVN_ADMIN_SECRET`. Public key: derived from the private key, exposed read-only at `GET /v1/bot/jwks` (or `.well-known`) so bots and proxies can verify; never logged |
| Token format | `ravn_bt_<base64url(claims)>.<base64url(mldsa_signature)>`; claims = `{kid, sub (access key), description, iat (start date, unix s), days (1–365 or null), scope: "bot"}`. The claims **are stored in the token itself**; the ML-DSA-65 signature over the exact claim bytes is the HMAC-equivalent integrity check (a signature instead of HMAC because verification needs only the public key — see next row). An ML-DSA-65 signature is 3309 bytes, so a token is ~4.6 KB |
| Expiry reference | Both: `iat` + `days` travel inside the signed token (so any replica can verify offline), and the same values are mirrored in the `bot_credentials` table as `start_date` + `registered_days` for listing/audit. Verification = signature valid **and** `now < iat + days*86400` (or `days is null` → forever). `days = 0` is rejected at issuance (a token born expired is useless); use `days: null` for forever |
| Revocation | Signed tokens are stateless, so revocation needs the registry: the `bot_credentials` row (`revoked_at`) is checked on every request in addition to the signature/expiry check. Revocation is immediate, like ADR-0023 |
| Webhooks | `POST /v1/bot/webhooks` (admin secret) with `{url?, description, days}` returns a unique webhook id `wh_<random>` plus its signed form. The bot's capability URL is `/bot/hook/<wh_id>.<base64url(sig)>` where `sig = mldsa_sign("hook:" + wh_id + ":" + expires)`. Ravn verifies the signature and the embedded expiry on each call — no DB lookup needed for validity, the DB row is for audit/revocation. Delivery of answers to a webhook-registered bot keeps the existing per-call `callback_url` + HMAC mechanism (ADR-0022/0025) |
| Bot endpoints | A dedicated `/bot/*` family mirroring the query surface for bots: `/bot/lookup/{function}` (and per-type shortcuts `/bot/ip`, `/bot/domain`, `/bot/url`, `/bot/hash`, `/bot/vulnerability` that map to the lookup functions). Same engine, same cache, same 202+callback fire-and-forget semantics. `/v1/*` keeps working with any valid token (ADR-0006 open access) |
| Rate limiting | **None.** Explicitly out of scope (ADR-0025); the admin secret is the limit on issuance |
| Logging | Issuance, revocation, verification failures and use are logged at NOTICE with the access key/webhook id — never the token or signature. Events go to stdout/stderr for Docker (ADR-0025) |

## Steps

### 1. Key management
- [x] 1.1 Add `cryptography` as a direct dependency (`pyproject.toml` + `uv lock`); it enters the
  SBOM by PURL (ADR-0021)
- [x] 1.2 `src/ravn/core/keys.py`: load-or-generate the ML-DSA-65 private key from
  `RAVN_BOT_SIGNING_KEY` (PEM) or generate + warn (and persist under `RAVN_DATA_DIR`) when
  unset; expose `public_key_pem()` and `kid` = SHA-256 of the public key, first 8 hex chars
- [x] 1.3 Config: new `bot_signing_key: SecretStr | None` in `src/ravn/config.py`; add to
  `secret_values()` for redaction; document in `docs/configuration.md` + `env.example`
- [x] 1.4 `ravn --check` warns when `RAVN_BOT_SIGNING_KEY` is unset (a key will be generated and
  persisted under `RAVN_DATA_DIR` on start)
- [x] 1.5 Tests: key load/generate roundtrip, `kid` stability, redaction of the PEM in logs

### 2. Signed token format and verifier
- [x] 2.1 `src/ravn/core/botauth.py`: `issue_token(private_key, *, sub, description, days) -> str`
  building the claims JSON (canonical, compact separators), signing, and returning
  `ravn_bt_…`; `verify_token(public_key, token, *, now) -> BotClaims | None` checking
  format, signature (constant-time), and `exp = iat + days*86400` vs `now` (forever when
  `days is None`)
- [x] 2.2 Unit tests: valid token verifies; tampered claims fail; wrong key fails; expired
  token fails; `days=None` never expires; `days` boundaries 1 and 365; `days=0` rejected at
  issuance; malformed tokens fail closed
- [x] 2.3 Constant-time comparison discipline and "never log the token" tests (redactor)

### 3. Storage and admin issuance endpoints (admin secret, fail closed)
- [x] 3.1 DB schema v6: `bot_credentials` table (`id` PK (`ravn_ak_…` style or `wh_…`),
  `kind` = `token|webhook`, `description`, `start_date` REAL, `registered_days` INTEGER NULL,
  `revoked_at` REAL NULL, `last_used_at` REAL NULL, `token_hash`/`sig_hash` TEXT — only hashes
  at rest, ADR-0023 rule)
- [x] 3.2 `POST /v1/bot/tokens` `{"description": …, "days": 30}` (or `{"days": null}` for
  forever; `days` must be 1–365 or null) with `Authorization: Bearer <RAVN_ADMIN_SECRET>` → `201`
  with the signed token shown **once**, plus `access_key`, `start_date`, `expires_at` (`null`
  for forever)
- [x] 3.3 `POST /v1/bot/webhooks` `{"description": …, "days": …}` → `201` with the unique
  webhook URL `/bot/hook/<wh_id>.<sig>` shown once
- [x] 3.4 `GET /v1/bot/credentials` (admin) lists ids, kind, description, start/expiry/revoked/
  last-used — never a token or signature; `DELETE /v1/bot/credentials/{id}` revokes
  (idempotent, 404 unknown)
- [x] 3.5 API tests: admin secret required (401 otherwise, fail closed when unset); a minted
  token works on `/bot/*` and `/v1/*`; after `DELETE` it is 401 on the next request; an
  expired token is 401; `GET /v1/bot/jwks` returns the public key, no auth needed
- [x] 3.6 Log create/revoke/auth-failure at NOTICE with the id and description only

### 4. Verification on requests
- [x] 4.1 Auth dependency `bot_authenticated` in `src/ravn/adapters/api.py`: parse the bearer,
  `verify_token` with the public key, check expiry, check the `bot_credentials` revocation
  (and `last_used_at`), else 401 with `WWW-Authenticate: Bearer`
- [x] 4.2 Webhook verification on `/bot/hook/{wh_id}.{sig}`: recompute the signature over
  `"hook:" + wh_id + ":" + exp` with the public key, constant-time compare, check expiry and
  revocation
- [x] 4.3 Keep the bootstrap `RAVN_API_TOKEN` and ADR-0023 tokens working on `/v1` and `/mcp`;
  `/bot/*` accepts bot tokens (and webhooks where applicable)
- [x] 4.4 Tests: 401 on bad signature/expired/revoked/missing; valid bot token passes; webhook
  URL with flipped signature char is 401; audit log carries no secrets

### 5. The `/bot/*` query surface
- [x] 5.1 `POST /bot/lookup/{function}` and the per-type shortcuts `POST /bot/ip|domain|url|hash|vulnerability`
  mapping to the loaded lookup functions (unknown type → 404); same engine, same lookup cache,
  same optional `callback_url` fire-and-forget semantics as `/v1` (ADR-0025)
- [x] 5.2 `POST /bot/tasks` — the bulk fire-and-forget entry point for bots (piece-by-piece
  signed callback delivery), same as `/v1/tasks` but bot-authenticated
- [x] 5.3 `GET /bot/lookups` lists the bot-callable functions
- [x] 5.4 Tests: each `/bot/*` endpoint answers, caches (repeat value → same result id), refuses
  bad tokens/webhooks with 401, and delivers signed pieces to a `callback_url` (respx)

### 6. Docs and rollout
- [x] 6.1 New ADR (0026) recording the signed-token + webhook decision, superseding the "token
  expiry not in v1" note in ADR-0023/docs/api-tokens.md
- [x] 6.2 Update `docs/bots.md` (bot auth: bearer token or webhook URL), `docs/commands.md`
  (the `/bot/*` catalogue), `docs/architecture.md` §7/§15, `docs/configuration.md`,
  `env.example`, `docs/api-tokens.md`
- [x] 6.3 `TODO.md`: move these items here and tick them as they land
- [x] 6.4 Rollout: deploy with the signing key set; issue one token per bot; revoke the old
  shared ADR-0023 tokens where they were shared; verify `docker logs` shows the NOTICE audit
  events on stdout and warnings on stderr

## Deliberately not in this plan

- Rate limiting (explicitly excluded; the admin secret is the issuance limit)
- Per-bot scoping of endpoints beyond `/bot/*` vs `/v1` (ADR-0006 open access stands; a change
  needs its own ADR)
- WebSockets for bots or MCP (the 2026-07-28 MCP spec has no WebSocket transport — ADR-0025)
- Storing bot results back in Ravn (results are not stored by id anymore, ADR-0025)
