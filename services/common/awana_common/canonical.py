"""Deterministic serialisation used for hashing and signing.

Every signature and every hash in this system is taken over bytes produced
here. Browser (TypeScript) and server (Python) must agree byte-for-byte, so the
rules are deliberately narrow:

  * object keys sorted ascending by code point;
  * no insignificant whitespace;
  * UTF-8, no ASCII escaping beyond what JSON requires;
  * numbers restricted to integers -- every monetary value crosses this
    boundary as a decimal *string* so that float formatting can never differ
    between JavaScript and Python.
"""

from __future__ import annotations

import hashlib
import json
from decimal import Decimal
from typing import Any


class NonCanonicalValue(TypeError):
    """Raised when a value cannot be serialised deterministically."""


def _check(value: Any, path: str = "$") -> Any:
    if value is None or isinstance(value, (str, bool)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        raise NonCanonicalValue(
            f"{path}: float values are not canonical; send money as a decimal string"
        )
    if isinstance(value, Decimal):
        raise NonCanonicalValue(
            f"{path}: Decimal must be formatted explicitly before canonicalisation"
        )
    if isinstance(value, (list, tuple)):
        return [_check(item, f"{path}[{index}]") for index, item in enumerate(value)]
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key in value:
            if not isinstance(key, str):
                raise NonCanonicalValue(f"{path}: object keys must be strings")
            out[key] = _check(value[key], f"{path}.{key}")
        return out
    raise NonCanonicalValue(f"{path}: unsupported type {type(value).__name__}")


def canonical_json(payload: Any) -> str:
    """Returns the canonical JSON text for ``payload``."""
    return json.dumps(
        _check(payload),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_bytes(payload: Any) -> bytes:
    return canonical_json(payload).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def money_str(value: Decimal | int | str) -> str:
    """Formats a monetary amount as a fixed two-decimal string."""
    return f"{Decimal(str(value)).quantize(Decimal('0.01')):f}"


def batch_ciphertext_hash(entries: list[tuple[int, bytes]]) -> str:
    """Hashes the ciphertext of a whole batch in a replay-stable order.

    ``entries`` is a list of ``(employee_id, packed_components_ciphertext)``.
    Entries are sorted by employee id and each one is length-prefixed so that
    concatenation is unambiguous, which stops an attacker from shifting bytes
    between adjacent lines while preserving the digest.
    """
    digest = hashlib.sha256()
    digest.update(b"awanasecure/batch-ciphertext/v1")
    for employee_id, ciphertext in sorted(entries, key=lambda item: item[0]):
        digest.update(employee_id.to_bytes(8, "big"))
        digest.update(len(ciphertext).to_bytes(8, "big"))
        digest.update(ciphertext)
    return digest.hexdigest()
