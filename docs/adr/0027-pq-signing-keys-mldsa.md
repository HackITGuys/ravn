# ADR-0027: Post-quantum signing keys — ML-DSA-65 (Dilithium, FIPS 204), not Ed25519 and not ML-KEM

- **Status:** Accepted
- **Date:** 2026-12-17
- **Amends:** [ADR-0026](0026-signed-bot-credentials.md) — only its key-algorithm decision (item 1 and
  the signature wording); the credential formats, issuance, registry and `/bot/*` surface are unchanged

## Context

ADR-0026 picked Ed25519 for the central signing pair. The owner then required the keys to be
post-quantum ("use the Kyber from NIST ML-KEM"). Kyber is standardized as **ML-KEM (FIPS 203)**,
which is a **key-encapsulation mechanism**: it encapsulates a shared secret for encryption. It has
no sign/verify operation, so it cannot back "sign on issuance, verify on every request". The
NIST post-quantum **signature** standards are **ML-DSA (Dilithium, FIPS 204)** and SLH-DSA
(SPHINCS+, FIPS 205); ML-DSA is the right fit here because it is fast and its signatures are the
smaller of the two families.

## Decision

1. **The central signing algorithm is ML-DSA-65** (NIST security category 3, ~AES-192),
   implemented via `cryptography` (`mldsa.MLDSA65PrivateKey`), already a direct dependency.
   `src/ravn/core/keys.py` exposes `ALGORITHM = "ML-DSA-65"`; PEM load/generate/persist, `kid`
   and the sign/verify API are unchanged from ADR-0026.
2. **`GET /v1/bot/jwks`** now returns `{"kty": "PQ", "alg": "ML-DSA-65", "use": "sig", "kid",
   "x"}` — `kty: "PQ"` because JWK has no ML-DSA registration yet; `x` is the base64url **raw**
   public key (1952 bytes for ML-DSA-65).
3. **Token sizes grow accordingly**: an ML-DSA-65 signature is 3309 bytes, so a `ravn_bt_…` bearer
   token is ~4.6 KB. Acceptable for `Authorization` headers on a cluster-internal service
   (uvicorn's default header limits are far above this). If header size ever becomes a problem,
   ML-DSA-44 (category 2, 2420-byte signatures, ~3.3 KB tokens) is the documented downgrade —
   a one-line change in `keys.py` plus re-issuance, not a new ADR.
4. **ML-KEM/Kyber is not used for signing** — it remains the right tool if Ravn ever needs PQ
   *encryption* (e.g. encrypting callback payloads); that would be a separate decision.

## Consequences

- Bot credentials are signed with a NIST-standardized PQ signature scheme; a future
  harvest-now-decrypt-later attacker cannot forge them with a quantum computer.
- Verification cost and key sizes are larger than Ed25519 (1952-byte public key, 3309-byte
  signatures) — negligible at this service's request rate.
- Rotation semantics are unchanged: set a new `RAVN_BOT_SIGNING_KEY`, re-issue, old tokens fail
  verification (fail closed). Mixing key algorithms across a rotation is not supported — one
  `kid`/`alg` at a time.
