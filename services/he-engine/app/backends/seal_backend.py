"""Default backend: Microsoft SEAL through the shared node-seal worker.

Section 9 of docs/build-contract.md fixes one SEAL implementation for every
tier, so the ciphertext the HR browser produces is loaded here byte-for-byte
with no re-encoding.

The bridge is constructed with ``allow_secret_key=False`` and
``allow_keygen=False``. Those flags become process arguments of the Node worker
and cannot be changed afterwards, so this tier is structurally incapable of
decrypting: the worker refuses secret key material before SEAL sees it, and a
session built without a secret key has no Decryptor at all.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Sequence

from awana_common.sealbridge import SealBridge, SealBridgeError, SealBridgeTimeout

from app.backends.base import (
    BackendLine,
    BatchEvaluation,
    CiphertextRejected,
    Evaluation,
    EvaluationFailed,
    HeBackend,
    KeyMaterial,
    LineEvaluation,
    net_pay_operations,
)

#: Worker error codes that mean "the caller sent us something unusable" rather
#: than "this engine is broken". They become 422s, not 502s.
_CALLER_FAULT_CODES = frozenset(
    {
        "ciphertext_rejected",
        "scale_mismatch",
        "context_mismatch",
        "context_invalid",
        "empty_sum",
        "empty_batch",
    }
)

_OPERATION_NAMES = {
    "scalarMultiplications": "scalar_multiplications",
    "rescales": "rescales",
    "rotations": "rotations",
    "ciphertextAdditions": "ciphertext_additions",
}


def _operations(raw: Mapping[str, Any] | None) -> dict[str, int]:
    if not raw:
        return {}
    return {
        _OPERATION_NAMES.get(key, key): int(value)
        for key, value in raw.items()
        if isinstance(value, (int, float))
    }


class SealBackend(HeBackend):
    """Drives services/sealbridge over its line-delimited JSON stdio channel."""

    name = "microsoft-seal/node-seal"

    def __init__(
        self,
        *,
        worker_path: str | Path | None = None,
        timeout_seconds: float = 600.0,
    ) -> None:
        self.bridge = SealBridge(
            allow_secret_key=False,
            allow_keygen=False,
            worker_path=Path(worker_path) if worker_path else None,
            timeout_seconds=timeout_seconds,
        )
        self._descriptor: dict[str, Any] | None = None

    # -- error translation -------------------------------------------------

    def _call(self, operation: str, action):
        try:
            return action()
        except SealBridgeTimeout as exc:
            raise EvaluationFailed(
                f"The evaluation backend did not finish {operation} in time.",
                code="evaluation_timeout",
            ) from exc
        except SealBridgeError as exc:
            if exc.code in _CALLER_FAULT_CODES:
                # The worker's own message names the SEAL failure and never
                # contains plaintext, but it can carry process detail, so only
                # the stable code crosses the boundary.
                raise CiphertextRejected(
                    "Microsoft SEAL could not load this ciphertext under the "
                    "loaded context.",
                    details={"reason": exc.code},
                ) from exc
            raise EvaluationFailed(
                "The evaluation backend could not complete the operation.",
                details={"reason": exc.code},
            ) from exc

    # -- HeBackend ---------------------------------------------------------

    def load_material(self, material: KeyMaterial) -> dict[str, Any]:
        descriptor = self._call(
            "key loading",
            lambda: self.bridge.load(
                paramsB64=material.params_b64,
                publicKeyB64=material.public_key_b64,
                relinKeysB64=material.relin_keys_b64,
                galoisKeysB64=material.galois_keys_b64,
            ),
        )
        self._descriptor = descriptor
        return descriptor

    def descriptor(self) -> dict[str, Any]:
        if self._descriptor is None:
            self._descriptor = self._call("descriptor", self.bridge.descriptor)
        return self._descriptor

    def evaluate_net_pay(self, ciphertext_b64: str) -> Evaluation:
        result = self._call(
            "net pay evaluation",
            lambda: self.bridge.evaluate_net_pay(ciphertext_b64),
        )
        return Evaluation(
            ciphertext_b64=result["ciphertextB64"],
            size_bytes=int(result["bytes"]),
            duration_ms=float(result["durationMs"]),
            operations=_operations(result.get("operations")),
        )

    def add_ciphertexts(self, ciphertexts_b64: Sequence[str]) -> Evaluation:
        result = self._call(
            "aggregation",
            lambda: self.bridge.add_ciphertexts(list(ciphertexts_b64)),
        )
        return Evaluation(
            ciphertext_b64=result["ciphertextB64"],
            size_bytes=int(result["bytes"]),
            duration_ms=float(result["durationMs"]),
            operations=_operations(result.get("operations")),
        )

    def evaluate_batch(self, lines: Sequence[BackendLine]) -> BatchEvaluation:
        """One round trip for the whole batch.

        Sending each line separately would move every ciphertext across the
        stdio channel twice -- once to evaluate and once to aggregate -- so the
        worker's own batch operation is used instead.
        """
        payload = [
            {"lineRef": line.line_ref, "ciphertextB64": line.ciphertext_b64}
            for line in lines
        ]
        result = self._call("batch evaluation", lambda: self.bridge.evaluate_batch(payload))

        evaluated = [
            LineEvaluation(
                line_ref=str(item["lineRef"]),
                ciphertext_b64=item["netPayCiphertextB64"],
                size_bytes=int(item["bytes"]),
                duration_ms=float(item["durationMs"]),
            )
            for item in result["lines"]
        ]
        aggregate_raw = result["aggregate"]
        aggregate = Evaluation(
            ciphertext_b64=aggregate_raw["ciphertextB64"],
            size_bytes=int(aggregate_raw["bytes"]),
            duration_ms=float(aggregate_raw["durationMs"]),
            operations=_operations(aggregate_raw.get("operations")),
        )
        return BatchEvaluation(
            lines=evaluated,
            aggregate=aggregate,
            total_duration_ms=float(result["totalDurationMs"]),
            # The worker reports operations only for the aggregation step, so the
            # per-line counts come from the packing contract.
            operations=net_pay_operations(len(evaluated)),
        )

    def close(self) -> None:
        self.bridge.close()
        self._descriptor = None
