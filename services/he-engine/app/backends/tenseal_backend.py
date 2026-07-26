"""TenSEAL evaluation backend for Linux deployments (HE_BACKEND=tenseal).

Status
------
This backend is **not** part of the default build and is **not** exercised by
`tests/test_engine.py`. It is driven only by `tests/interop/`, which skips with
a printed reason wherever `import tenseal` fails. Nothing here should be read as
"tested on this machine": TenSEAL publishes Linux and macOS wheels only, and the
prototype is developed and demonstrated on the SEAL backend.

Why raw node-seal ciphertext cannot be handed to TenSEAL
-------------------------------------------------------
TenSEAL does not consume Microsoft SEAL's own serialisation. A
``ts.CKKSVector`` is a TenSEAL object -- a SEAL ``Ciphertext`` (often several of
them) wrapped in TenSEAL's protobuf envelope together with the vector size and
the metadata TenSEAL needs to interpret the packing. ``ts.ckks_vector_from``
parses that protobuf; handed the base64 of a bare SEAL ciphertext, as produced
by ``Ciphertext.saveToBase64`` in the browser, it fails to parse -- and if it
did parse it would still not know the encrypted vector's length. The same
asymmetry applies to the context: ``ts.context_from`` expects a serialised
``TENSEALContext``, not SEAL ``EncryptionParameters``.

This backend is therefore only valid in a deployment where **the browser also
produces TenSEAL-framed payloads** and the Finance Decryption Service publishes
a TenSEAL-serialised context, i.e. where TenSEAL (or its WebAssembly build) has
replaced node-seal on both sides. Pointing it at the node-seal browser bundle
shipped with this prototype will fail at ``load_material`` with a clear error,
which is the intended behaviour: section 9 of docs/build-contract.md records
that one SEAL implementation in every tier is the smaller, honest bridge.

Custody
-------
Nothing here builds a ``Decryptor`` or calls ``decrypt``. The context is
asserted to be public-only on load: a TenSEAL context that still carries a
secret key is refused rather than silently used, because this tier must be
incapable of decryption regardless of what the key service sent.
"""

from __future__ import annotations

import base64
import binascii
import time
from typing import Any, Sequence

from awana_common.slots import (
    BLOCK_SIZE,
    CKKS_PARAMS,
    NET_PAY_WEIGHTS,
    PACKING_VERSION,
    SLOT_ORDER,
)

from app.backends.base import (
    BackendUnavailable,
    CiphertextRejected,
    Evaluation,
    EvaluationFailed,
    HeBackend,
    KeyMaterial,
    net_pay_operations,
)

_IMPORT_HINT = (
    "The TenSEAL backend was selected (HE_BACKEND=tenseal) but `import tenseal` "
    "failed. TenSEAL publishes Linux and macOS wheels only; install it with "
    "`pip install tenseal` on a supported platform, or set HE_BACKEND=seal to "
    "use the node-seal bridge that this build ships with."
)


def _tenseal():
    """Imports TenSEAL on first use so the module is importable everywhere."""
    try:
        import tenseal as ts  # noqa: PLC0415 - deliberate lazy import
    except ImportError as exc:  # pragma: no cover - platform dependent
        raise BackendUnavailable(_IMPORT_HINT, code="tenseal_unavailable") from exc
    return ts


def _decode(ciphertext_b64: str, *, what: str) -> bytes:
    try:
        return base64.b64decode(ciphertext_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CiphertextRejected(f"The {what} is not valid base64.") from exc


class TenSealBackend(HeBackend):
    """TenSEAL CKKSVector evaluator. Public context only, never a Decryptor."""

    name = "tenseal"

    def __init__(self) -> None:
        self._context: Any = None
        self._descriptor: dict[str, Any] | None = None
        self._material: KeyMaterial | None = None

    # -- HeBackend ---------------------------------------------------------

    def load_material(self, material: KeyMaterial) -> dict[str, Any]:
        ts = _tenseal()
        serialised = _decode(material.params_b64, what="context")
        try:
            context = ts.context_from(serialised)
        except Exception as exc:  # noqa: BLE001 - reported as a configuration fault
            raise BackendUnavailable(
                "TenSEAL could not parse the published context. This backend "
                "requires a TenSEAL-serialised context and TenSEAL-framed "
                "ciphertext; raw Microsoft SEAL parameters from the node-seal "
                "tiers are a different format. See the module docstring.",
                code="tenseal_context_rejected",
            ) from exc

        if context.is_private():
            # A private context carries the secret key, which this tier must
            # never hold. Refuse rather than "just not decrypting".
            raise BackendUnavailable(
                "The published TenSEAL context contains a secret key. The "
                "evaluation tier refuses private key material.",
                code="secret_key_offered",
            )

        context.global_scale = float(2**CKKS_PARAMS["scaleBits"])
        self._context = context
        self._material = material
        self._descriptor = {
            "scheme": CKKS_PARAMS["scheme"],
            "polyModulusDegree": CKKS_PARAMS["polyModulusDegree"],
            "coeffModulusBits": list(CKKS_PARAMS["coeffModulusBits"]),
            "scaleBits": CKKS_PARAMS["scaleBits"],
            "securityLevel": CKKS_PARAMS["securityLevel"],
            "slotCount": CKKS_PARAMS["polyModulusDegree"] // 2,
            "blockSize": BLOCK_SIZE,
            "slotOrder": list(SLOT_ORDER),
            "packingVersion": PACKING_VERSION,
            "contextFingerprint": material.context_fingerprint,
            "publicKeyFingerprint": material.public_key_fingerprint,
            # Capabilities are reported from the material that was published
            # rather than probed on the context object, so this line does not
            # depend on a TenSEAL introspection API that may differ by version.
            "capabilities": {
                "encrypt": bool(material.public_key_b64),
                "evaluate": bool(material.galois_keys_b64),
                "decrypt": False,
            },
        }
        return self._descriptor

    def descriptor(self) -> dict[str, Any]:
        if self._descriptor is None:
            raise EvaluationFailed(
                "No CKKS context is loaded.", code="context_not_loaded"
            )
        return self._descriptor

    def _load_vector(self, ciphertext_b64: str):
        ts = _tenseal()
        if self._context is None:
            raise EvaluationFailed(
                "No CKKS context is loaded.", code="context_not_loaded"
            )
        raw = _decode(ciphertext_b64, what="ciphertext")
        try:
            return ts.ckks_vector_from(self._context, raw)
        except Exception as exc:  # noqa: BLE001 - caller supplied the bytes
            raise CiphertextRejected(
                "TenSEAL could not load this ciphertext under the loaded context."
            ) from exc

    def evaluate_net_pay(self, ciphertext_b64: str) -> Evaluation:
        started_at = time.perf_counter()
        vector = self._load_vector(ciphertext_b64)
        try:
            # The FR7 circuit, identical to services/sealbridge/src/ckks.mjs:
            # one plaintext multiplication by the +1/-1/0 component mask, then a
            # rotate-and-add fold so slot 0 holds net pay. TenSEAL exposes the
            # fold as `sum()` -- internally the same log2(BLOCK_SIZE) Galois
            # rotations and additions -- rather than as individual rotate steps.
            masked = vector.mul(list(float(w) for w in NET_PAY_WEIGHTS))
            folded = masked.sum()
            payload = folded.serialize()
        except Exception as exc:  # noqa: BLE001 - surfaced without internals
            raise EvaluationFailed(
                "The TenSEAL backend could not evaluate net pay.",
                details={"reason": type(exc).__name__},
            ) from exc

        return Evaluation(
            ciphertext_b64=base64.b64encode(payload).decode("ascii"),
            size_bytes=len(payload),
            duration_ms=(time.perf_counter() - started_at) * 1000.0,
            operations=net_pay_operations(1),
        )

    def add_ciphertexts(self, ciphertexts_b64: Sequence[str]) -> Evaluation:
        if not ciphertexts_b64:
            raise CiphertextRejected(
                "At least one ciphertext is required.", code="empty_sum"
            )
        started_at = time.perf_counter()
        accumulator = self._load_vector(ciphertexts_b64[0])
        try:
            for ciphertext_b64 in ciphertexts_b64[1:]:
                accumulator += self._load_vector(ciphertext_b64)
            payload = accumulator.serialize()
        except CiphertextRejected:
            raise
        except Exception as exc:  # noqa: BLE001 - surfaced without internals
            raise EvaluationFailed(
                "The TenSEAL backend could not aggregate the batch.",
                details={"reason": type(exc).__name__},
            ) from exc

        return Evaluation(
            ciphertext_b64=base64.b64encode(payload).decode("ascii"),
            size_bytes=len(payload),
            duration_ms=(time.perf_counter() - started_at) * 1000.0,
            operations={"ciphertext_additions": len(ciphertexts_b64) - 1},
        )
