"""AES-256-GCM envelope encryption for non-payroll sensitive fields.

Used for employee bank-account identifiers (FR2) and, inside the Finance
Decryption Service only, for the CKKS secret key at rest. The key-encryption
key arrives from the environment; there is no default value, because a default
would end up in a repository and then in a deployment.
"""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from awana_common.errors import AwanaError

NONCE_BYTES = 12
KEY_BYTES = 32


class KeyMaterialError(AwanaError):
    status_code = 500
    code = "key_material_error"


@dataclass(frozen=True)
class Sealed:
    nonce: bytes
    ciphertext: bytes

    def to_bytes(self) -> bytes:
        return self.nonce + self.ciphertext

    @classmethod
    def from_bytes(cls, blob: bytes) -> "Sealed":
        if len(blob) <= NONCE_BYTES:
            raise KeyMaterialError("Sealed blob is truncated.")
        return cls(nonce=blob[:NONCE_BYTES], ciphertext=blob[NONCE_BYTES:])


class EnvelopeCipher:
    """Authenticated encryption bound to a caller-supplied context string."""

    def __init__(self, key: bytes) -> None:
        if len(key) != KEY_BYTES:
            raise KeyMaterialError(
                f"Envelope key must be {KEY_BYTES} bytes, received {len(key)}."
            )
        self._aead = AESGCM(key)

    @classmethod
    def from_base64(cls, encoded: str) -> "EnvelopeCipher":
        try:
            key = base64.b64decode(encoded, validate=True)
        except Exception as exc:  # noqa: BLE001 - surfaced as a config error
            raise KeyMaterialError("Envelope key is not valid base64.") from exc
        return cls(key)

    @classmethod
    def from_env(cls, variable: str) -> "EnvelopeCipher":
        encoded = os.environ.get(variable)
        if not encoded:
            raise KeyMaterialError(
                f"{variable} is not set. Generate one with "
                "`python -c \"import base64,os;print(base64.b64encode(os.urandom(32)).decode())\"`."
            )
        return cls.from_base64(encoded)

    @staticmethod
    def generate_key_base64() -> str:
        return base64.b64encode(os.urandom(KEY_BYTES)).decode("ascii")

    def seal(self, plaintext: bytes, *, context: str) -> bytes:
        nonce = os.urandom(NONCE_BYTES)
        ciphertext = self._aead.encrypt(nonce, plaintext, context.encode("utf-8"))
        return Sealed(nonce, ciphertext).to_bytes()

    def open(self, blob: bytes, *, context: str) -> bytes:
        sealed = Sealed.from_bytes(blob)
        try:
            return self._aead.decrypt(
                sealed.nonce, sealed.ciphertext, context.encode("utf-8")
            )
        except Exception as exc:  # noqa: BLE001 - do not echo crypto internals
            raise KeyMaterialError(
                "Sealed value failed authentication under this key and context."
            ) from exc
