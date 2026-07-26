"""The evaluation backend contract.

A backend owns whatever homomorphic library actually performs the FR7 circuit.
It is handed public key material, evaluates, and hands ciphertext back. It is
never given a secret key and has no method that would decrypt one, so swapping
a backend cannot widen what this tier is able to see.

Two implementations exist: ``seal_backend`` (default, drives the shared
node-seal worker in services/sealbridge) and ``tenseal_backend`` (Linux only,
selected with HE_BACKEND=tenseal).
"""

from __future__ import annotations

import math
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from awana_common.errors import AwanaError
from awana_common.slots import BLOCK_SIZE


class CiphertextRejected(AwanaError):
    """The caller supplied something this context cannot load as ciphertext."""

    status_code = 422
    code = "ciphertext_rejected"


class EvaluationFailed(AwanaError):
    """The backend could not complete the circuit."""

    status_code = 502
    code = "evaluation_failed"


class BackendUnavailable(AwanaError):
    """The selected backend cannot run in this deployment."""

    status_code = 503
    code = "backend_unavailable"


@dataclass(frozen=True, repr=False)
class KeyMaterial:
    """Public evaluation material for one key version.

    There is no field for a secret key, and ``__repr__`` is overridden so that
    an accidental log line or traceback prints sizes rather than key bytes.
    """

    key_version_uid: str
    packing_version: str
    params_b64: str
    galois_keys_b64: str
    relin_keys_b64: str | None = None
    public_key_b64: str | None = None
    context_fingerprint: str | None = None
    public_key_fingerprint: str | None = None

    def __repr__(self) -> str:
        return (
            f"KeyMaterial(key_version_uid={self.key_version_uid!r}, "
            f"packing_version={self.packing_version!r}, "
            f"params={len(self.params_b64)}b64, "
            f"galois={len(self.galois_keys_b64)}b64, "
            f"relin={len(self.relin_keys_b64 or '')}b64, "
            f"public={len(self.public_key_b64 or '')}b64)"
        )


@dataclass(frozen=True)
class BackendLine:
    """One validated input line. ``size_bytes`` is the decoded ciphertext size."""

    line_ref: str
    ciphertext_b64: str
    size_bytes: int


@dataclass(frozen=True)
class Evaluation:
    ciphertext_b64: str
    size_bytes: int
    duration_ms: float
    operations: Mapping[str, int] = field(default_factory=dict)


@dataclass(frozen=True)
class LineEvaluation:
    line_ref: str
    ciphertext_b64: str
    size_bytes: int
    duration_ms: float


@dataclass(frozen=True)
class BatchEvaluation:
    lines: list[LineEvaluation]
    aggregate: Evaluation
    total_duration_ms: float
    operations: Mapping[str, int]


def net_pay_operations(line_count: int) -> dict[str, int]:
    """Operation count for ``line_count`` net-pay evaluations plus the sum.

    Derived from the packing contract rather than hard-coded: folding a
    BLOCK_SIZE-slot block into slot 0 costs log2(BLOCK_SIZE) rotations, each
    followed by one ciphertext addition, after a single masked multiplication
    and its rescale. Summing n results costs a further n-1 additions.
    """
    rotations = int(math.log2(BLOCK_SIZE))
    return {
        "scalar_multiplications": line_count,
        "rescales": line_count,
        "rotations": line_count * rotations,
        "ciphertext_additions": line_count * rotations + max(0, line_count - 1),
    }


def merge_operations(*counts: Mapping[str, int]) -> dict[str, int]:
    total: dict[str, int] = {}
    for group in counts:
        for name, value in group.items():
            total[name] = total.get(name, 0) + int(value)
    return total


class HeBackend(ABC):
    """A homomorphic evaluator that can never decrypt."""

    #: Short identifier recorded against every computation (he_computation.engine).
    name: str = "abstract"

    @abstractmethod
    def load_material(self, material: KeyMaterial) -> dict[str, Any]:
        """Loads public evaluation material and returns the context descriptor.

        The descriptor must report ``capabilities.decrypt == False``; the engine
        refuses to serve a backend that claims otherwise.
        """

    @abstractmethod
    def evaluate_net_pay(self, ciphertext_b64: str) -> Evaluation:
        """Applies the net-pay mask and folds the block into slot 0."""

    @abstractmethod
    def add_ciphertexts(self, ciphertexts_b64: Sequence[str]) -> Evaluation:
        """Homomorphically sums already-evaluated net pay ciphertexts."""

    @abstractmethod
    def descriptor(self) -> dict[str, Any]:
        """The loaded context descriptor."""

    def evaluate_batch(self, lines: Sequence[BackendLine]) -> BatchEvaluation:
        """Evaluates every line and then sums them.

        The default composes the two primitives above; a backend able to do the
        whole batch in one round trip should override this.
        """
        import time

        started_at = time.perf_counter()
        evaluated: list[LineEvaluation] = []
        operations: list[Mapping[str, int]] = []
        for line in lines:
            result = self.evaluate_net_pay(line.ciphertext_b64)
            operations.append(result.operations)
            evaluated.append(
                LineEvaluation(
                    line_ref=line.line_ref,
                    ciphertext_b64=result.ciphertext_b64,
                    size_bytes=result.size_bytes,
                    duration_ms=result.duration_ms,
                )
            )
        aggregate = self.add_ciphertexts([item.ciphertext_b64 for item in evaluated])
        operations.append(aggregate.operations)
        return BatchEvaluation(
            lines=evaluated,
            aggregate=aggregate,
            total_duration_ms=(time.perf_counter() - started_at) * 1000.0,
            operations=merge_operations(*operations),
        )

    def close(self) -> None:
        """Releases any child process or native handle. Safe to call twice."""
