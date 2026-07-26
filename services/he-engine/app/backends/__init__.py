"""Evaluation backends for the HE processing engine."""

from __future__ import annotations

from app.backends.base import (
    BackendLine,
    BackendUnavailable,
    BatchEvaluation,
    CiphertextRejected,
    Evaluation,
    EvaluationFailed,
    HeBackend,
    KeyMaterial,
    LineEvaluation,
    merge_operations,
    net_pay_operations,
)

__all__ = [
    "BackendLine",
    "BackendUnavailable",
    "BatchEvaluation",
    "CiphertextRejected",
    "Evaluation",
    "EvaluationFailed",
    "HeBackend",
    "KeyMaterial",
    "LineEvaluation",
    "create_backend",
    "merge_operations",
    "net_pay_operations",
]


def create_backend(
    name: str,
    *,
    worker_path: str | None = None,
    timeout_seconds: float = 600.0,
) -> HeBackend:
    """Builds the backend named by HE_BACKEND.

    Each implementation is imported only when it is selected, so a deployment
    without TenSEAL installed still starts on the default SEAL bridge.
    """
    selected = (name or "seal").strip().lower()
    if selected == "seal":
        from app.backends.seal_backend import SealBackend

        return SealBackend(worker_path=worker_path, timeout_seconds=timeout_seconds)
    if selected == "tenseal":
        from app.backends.tenseal_backend import TenSealBackend

        return TenSealBackend()
    raise BackendUnavailable(
        f"Unknown HE backend {selected!r}; expected 'seal' or 'tenseal'.",
        code="unknown_backend",
    )
