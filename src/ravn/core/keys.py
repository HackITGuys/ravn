"""The central post-quantum signing key pair for bot credentials (PLAN-TOKENIZATION.md,
ADR-0026 as amended by ADR-0027).

The algorithm is **ML-DSA-65 (Dilithium, NIST FIPS 204)** — the NIST post-quantum *signature*
standard. (ML-KEM/Kyber, FIPS 203, is a key-encapsulation mechanism: it encrypts, it cannot
sign, so it cannot back token verification. If PQ encryption is ever needed, ML-KEM is the
companion.) Token signatures are ~3.3 KB, so a `ravn_bt_…` bearer token is ~4.6 KB — fine for
an `Authorization` header on a cluster-internal service.

The private key is a managed secret: `RAVN_BOT_SIGNING_KEY` (PEM, env or
`/run/secrets/ravn_bot_signing_key`). When it is unset, one is generated once and persisted
under `RAVN_DATA_DIR/bot_signing_key.pem` (mode 0600) — `/data` is the only writable path in
the container — so restarts keep verifying the tokens they issued. Rotation means setting a
new `RAVN_BOT_SIGNING_KEY` and re-issuing credentials; old tokens fail verification.

The public key needs no secrecy: it is derived from the private key and exposed read-only at
`GET /v1/bot/jwks` so bots and proxies can verify tokens themselves. `kid` (first 8 hex of
SHA-256 over the raw public key) travels inside every issued token.
"""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from ravn.logging import get_logger

log = get_logger(__name__)

ALGORITHM = "ML-DSA-65"
"""The PQ signature algorithm (NIST FIPS 204); carried in the JWKS entry as `alg`."""

KEY_FILE_NAME = "bot_signing_key.pem"
"""Where a generated key is persisted under RAVN_DATA_DIR when RAVN_BOT_SIGNING_KEY is unset."""


class SigningKeys:
    """The central ML-DSA-65 pair: sign on issuance, verify on requests."""

    def __init__(self, private_key: mldsa.MLDSA65PrivateKey) -> None:
        self._private = private_key

    @classmethod
    def generate(cls) -> SigningKeys:
        return cls(mldsa.MLDSA65PrivateKey.generate())

    @classmethod
    def from_pem(cls, pem: str) -> SigningKeys:
        key = serialization.load_pem_private_key(pem.encode(), password=None)
        if not isinstance(key, mldsa.MLDSA65PrivateKey):
            raise ValueError("RAVN_BOT_SIGNING_KEY must be an ML-DSA-65 private key (PEM)")
        return cls(key)

    def private_pem(self) -> str:
        """The PEM of the private key — a secret; never log it (the redactor covers it)."""
        pem = self._private.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        return pem.decode()

    @property
    def public_key(self) -> mldsa.MLDSA65PublicKey:
        return self._private.public_key()

    def public_pem(self) -> str:
        pem = self.public_key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return pem.decode()

    def _raw_public(self) -> bytes:
        return self.public_key.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    @property
    def public_jwk_x(self) -> str:
        """The raw public key, base64url — the `x` member of the JWKS entry."""
        return base64.urlsafe_b64encode(self._raw_public()).rstrip(b"=").decode()

    @property
    def kid(self) -> str:
        """Key id: first 8 hex chars of SHA-256 over the raw public key."""
        return hashlib.sha256(self._raw_public()).hexdigest()[:8]

    def sign(self, message: bytes) -> bytes:
        return self._private.sign(message)

    def verify(self, message: bytes, signature: bytes) -> bool:
        """A bad signature raises InvalidSignature, mapped to False here; the comparison
        inside ML-DSA verification is constant-time."""
        try:
            self.public_key.verify(signature, message)
        except InvalidSignature:
            return False
        return True


def load_or_generate(data_dir: Path, configured_pem: str | None) -> SigningKeys:
    """The configured key, or a freshly generated one persisted under `data_dir`."""
    if configured_pem:
        return SigningKeys.from_pem(configured_pem)
    key_path = data_dir / KEY_FILE_NAME
    if key_path.is_file():
        keys = SigningKeys.from_pem(key_path.read_text(encoding="utf-8"))
        log.notice("bot signing key loaded", extra={"kid": keys.kid, "alg": ALGORITHM})
        return keys
    keys = SigningKeys.generate()
    data_dir.mkdir(parents=True, exist_ok=True)
    key_path.write_text(keys.private_pem(), encoding="utf-8")
    key_path.chmod(0o600)
    log.warning(
        "RAVN_BOT_SIGNING_KEY is not set: generated a new ML-DSA-65 key pair and persisted it",
        extra={"kid": keys.kid, "path": str(key_path)},
    )
    return keys
