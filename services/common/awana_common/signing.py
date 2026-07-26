"""Approval signatures for payroll batches (FR6, FR8, NFR3).

Design notes
------------
*Algorithm*: ECDSA over NIST P-256 with SHA-256, signatures in raw IEEE P1363
form (r||s, 64 bytes). P-256 is chosen over Ed25519 purely for reach: WebCrypto
exposes P-256 everywhere, whereas Ed25519 is still recent in several browsers,
and the private key has to be usable *in the signer's browser* for this control
to mean anything.

*Custody*: the signer's private key never exists on the server in usable form.
It is generated once, wrapped with AES-256-GCM under a key derived by
PBKDF2-HMAC-SHA256 from a **signing passphrase that is distinct from the login
password and is never transmitted**, and only the wrapped blob plus the public
key are stored. The application server can therefore verify a signature but
cannot produce one, which is what makes "signed by the HR Checker" a statement
about a person rather than about the server.
"""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils as asym_utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from awana_common.errors import AwanaError

SIGNATURE_ALGORITHM = "ECDSA_P256_SHA256_P1363"
KDF_NAME = "PBKDF2-HMAC-SHA256"
KDF_ITERATIONS = 600_000
KDF_SALT_BYTES = 16
WRAP_NONCE_BYTES = 12
SIGNATURE_BYTES = 64
COORDINATE_BYTES = 32


class SigningError(AwanaError):
    status_code = 400
    code = "signature_invalid"


@dataclass(frozen=True)
class SigningKeyBundle:
    """What the server is allowed to persist for a signer."""

    public_key_spki: bytes
    wrapped_private_key: bytes
    kdf_salt: bytes
    kdf_iterations: int = KDF_ITERATIONS

    def as_record(self) -> dict[str, object]:
        return {
            "signing_public_key": self.public_key_spki,
            "signing_key_wrapped": self.wrapped_private_key,
            "signing_key_salt": self.kdf_salt,
            "signing_key_iterations": self.kdf_iterations,
            "signing_algorithm": SIGNATURE_ALGORITHM,
        }


def _derive(passphrase: str, salt: bytes, iterations: int) -> bytes:
    if not passphrase:
        raise SigningError("A signing passphrase is required.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(passphrase.encode("utf-8"))


def generate_signing_key() -> tuple[bytes, bytes]:
    """Returns ``(pkcs8_private_der, spki_public_der)``."""
    private_key = ec.generate_private_key(ec.SECP256R1())
    private_der = private_key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    public_der = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_der, public_der


def wrap_signing_key(
    private_der: bytes,
    passphrase: str,
    *,
    salt: bytes | None = None,
    iterations: int = KDF_ITERATIONS,
    context: str = "awanasecure/signing-key/v1",
) -> SigningKeyBundle:
    salt = salt or os.urandom(KDF_SALT_BYTES)
    key = _derive(passphrase, salt, iterations)
    nonce = os.urandom(WRAP_NONCE_BYTES)
    blob = AESGCM(key).encrypt(nonce, private_der, context.encode("utf-8"))
    public_der = (
        serialization.load_der_private_key(private_der, password=None)
        .public_key()
        .public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return SigningKeyBundle(
        public_key_spki=public_der,
        wrapped_private_key=nonce + blob,
        kdf_salt=salt,
        kdf_iterations=iterations,
    )


def unwrap_signing_key(
    wrapped: bytes,
    passphrase: str,
    salt: bytes,
    *,
    iterations: int = KDF_ITERATIONS,
    context: str = "awanasecure/signing-key/v1",
) -> bytes:
    key = _derive(passphrase, salt, iterations)
    nonce, blob = wrapped[:WRAP_NONCE_BYTES], wrapped[WRAP_NONCE_BYTES:]
    try:
        return AESGCM(key).decrypt(nonce, blob, context.encode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - message must not distinguish causes
        raise SigningError("The signing passphrase is incorrect.") from exc


def sign_payload(private_der: bytes, payload: bytes) -> bytes:
    """Signs ``payload`` and returns a 64-byte P1363 signature."""
    private_key = serialization.load_der_private_key(private_der, password=None)
    if not isinstance(private_key, ec.EllipticCurvePrivateKey):
        raise SigningError("Signing key is not an EC private key.")
    der_signature = private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
    r, s = asym_utils.decode_dss_signature(der_signature)
    return r.to_bytes(COORDINATE_BYTES, "big") + s.to_bytes(COORDINATE_BYTES, "big")


def verify_payload(public_spki: bytes, payload: bytes, signature: bytes) -> bool:
    """Verifies a 64-byte P1363 signature. Returns False rather than raising."""
    if signature is None or len(signature) != SIGNATURE_BYTES:
        return False
    try:
        public_key = serialization.load_der_public_key(public_spki)
        if not isinstance(public_key, ec.EllipticCurvePublicKey):
            return False
        r = int.from_bytes(signature[:COORDINATE_BYTES], "big")
        s = int.from_bytes(signature[COORDINATE_BYTES:], "big")
        public_key.verify(
            asym_utils.encode_dss_signature(r, s),
            payload,
            ec.ECDSA(hashes.SHA256()),
        )
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def public_key_fingerprint(public_spki: bytes) -> str:
    import hashlib

    return hashlib.sha256(public_spki).hexdigest()[:32]


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def unb64(value: str) -> bytes:
    return base64.b64decode(value, validate=True)
