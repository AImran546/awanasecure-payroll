"""Outbound clients for the two services the API is allowed to talk to.

The application API can ask the HE engine to compute on ciphertext, and can ask
the Finance Decryption Service to publish public key material or to decrypt an
*already authorised* batch. It has no endpoint available to it that returns the
CKKS secret key -- the decryption service simply does not expose one, which is
asserted by tests/test_key_custody.py.
"""

from __future__ import annotations

from typing import Any

import requests
from flask import current_app

from awana_common.errors import AwanaError, UpstreamError


class UpstreamRejected(AwanaError):
    """The upstream service refused the request for a stated reason."""

    status_code = 422
    code = "upstream_rejected"


def _post(base_url: str, path: str, payload: dict[str, Any], *, timeout: int) -> dict:
    token = current_app.config["SERVICE_TOKEN"]
    url = f"{base_url.rstrip('/')}{path}"
    try:
        response = requests.post(
            url,
            json=payload,
            timeout=timeout,
            headers={
                "X-Service-Token": token,
                "X-Request-Id": current_app.config.get("CURRENT_REQUEST_ID", ""),
                "Content-Type": "application/json",
            },
        )
    except requests.Timeout as exc:
        raise UpstreamError(
            f"{path} did not respond within {timeout}s.", code="upstream_timeout"
        ) from exc
    except requests.RequestException as exc:
        raise UpstreamError(
            f"Could not reach the service at {base_url}.", code="upstream_unreachable"
        ) from exc

    if response.status_code >= 500:
        raise UpstreamError(
            f"The service at {base_url} reported an internal failure.",
            code="upstream_failed",
        )
    try:
        body = response.json()
    except ValueError as exc:
        raise UpstreamError("The service returned a malformed response.") from exc

    if response.status_code >= 400:
        error = body.get("error", {}) if isinstance(body, dict) else {}
        raise UpstreamRejected(
            error.get("message", "The upstream service rejected the request."),
            code=error.get("code", "upstream_rejected"),
            details={"upstream_status": response.status_code},
        )
    return body


def _get(base_url: str, path: str, *, timeout: int) -> dict:
    token = current_app.config["SERVICE_TOKEN"]
    url = f"{base_url.rstrip('/')}{path}"
    try:
        response = requests.get(
            url, timeout=timeout, headers={"X-Service-Token": token}
        )
    except requests.Timeout as exc:
        raise UpstreamError(
            f"{path} did not respond within {timeout}s.", code="upstream_timeout"
        ) from exc
    except requests.RequestException as exc:
        raise UpstreamError(
            f"Could not reach the service at {base_url}.", code="upstream_unreachable"
        ) from exc

    if response.status_code >= 500:
        raise UpstreamError(
            f"The service at {base_url} reported an internal failure.",
            code="upstream_failed",
        )
    try:
        body = response.json()
    except ValueError as exc:
        raise UpstreamError("The service returned a malformed response.") from exc

    if response.status_code >= 400:
        # Distinguishing "no key has been generated yet" from "the host is
        # unreachable" is the difference between a one-command fix and an hour
        # of guessing, so the upstream code is propagated rather than flattened.
        error = body.get("error", {}) if isinstance(body, dict) else {}
        raise UpstreamRejected(
            error.get("message", f"{path} was rejected by the upstream service."),
            code=error.get("code", "upstream_rejected"),
            details={"upstream_status": response.status_code, "path": path},
        )
    return body


class HeEngineClient:
    """Ciphertext-only evaluation tier. Holds public and evaluation keys."""

    def __init__(self, base_url: str, timeout: int) -> None:
        self.base_url = base_url
        self.timeout = timeout

    def health(self) -> dict:
        return _get(self.base_url, "/health", timeout=10)

    def context(self) -> dict:
        return _get(self.base_url, "/v1/context", timeout=30)

    def compute_batch(
        self,
        *,
        batch_uid: str,
        key_version_uid: str,
        lines: list[dict[str, Any]],
    ) -> dict:
        return _post(
            self.base_url,
            "/v1/compute/net-pay",
            {
                "batch_uid": batch_uid,
                "key_version_uid": key_version_uid,
                "lines": lines,
            },
            timeout=self.timeout,
        )


class DecryptionServiceClient:
    """The Finance Decryption Service ("Bank Portal") -- sole secret-key holder."""

    def __init__(self, base_url: str, timeout: int) -> None:
        self.base_url = base_url
        self.timeout = timeout

    def health(self) -> dict:
        return _get(self.base_url, "/health", timeout=10)

    def active_key(self) -> dict:
        """Context parameters and public key for browser encryption."""
        return _get(self.base_url, "/v1/keys/active", timeout=60)

    def evaluation_material(self) -> dict:
        """Params plus relinearisation and Galois keys for the HE engine."""
        return _get(self.base_url, "/v1/keys/evaluation", timeout=120)

    def rotate_key(self, *, actor: str, reason: str) -> dict:
        return _post(
            self.base_url,
            "/v1/keys/rotate",
            {"actor": actor, "reason": reason},
            timeout=self.timeout,
        )

    def register_signer(
        self,
        *,
        signer_user_id: int,
        username: str,
        role_code: str,
        public_key_b64: str,
        note: str | None = None,
    ) -> dict:
        """Tells the decryption service which key belongs to which signer.

        Without this the decryption service can only check that an evidence
        bundle is self-consistent, not that the key signing it is the HR
        Checker's. Registration happens when the signer creates or rotates
        their key, which requires them to have authenticated and re-entered
        their password.
        """
        return _post(
            self.base_url,
            "/v1/signers",
            {
                "signer_user_id": int(signer_user_id),
                "username": username,
                "role_code": role_code,
                "public_key_b64": public_key_b64,
                "note": note,
            },
            timeout=self.timeout,
        )

    def decrypt_batch(self, evidence: dict[str, Any]) -> dict:
        return _post(
            self.base_url, "/v1/batches/decrypt", evidence, timeout=self.timeout
        )

    def payslips(self, batch_uid: str) -> dict:
        return _get(self.base_url, f"/v1/batches/{batch_uid}/payslips", timeout=120)

    def statutory(self, batch_uid: str) -> dict:
        return _get(self.base_url, f"/v1/batches/{batch_uid}/statutory", timeout=120)

    def release_payment(self, *, batch_uid: str, authorised_by: str) -> dict:
        return _post(
            self.base_url,
            f"/v1/batches/{batch_uid}/release",
            {"authorised_by": authorised_by},
            timeout=self.timeout,
        )


def he_engine() -> HeEngineClient:
    return HeEngineClient(
        current_app.config["HE_ENGINE_URL"],
        current_app.config["UPSTREAM_TIMEOUT_SECONDS"],
    )


def decryption_service() -> DecryptionServiceClient:
    return DecryptionServiceClient(
        current_app.config["DECRYPTION_SERVICE_URL"],
        current_app.config["UPSTREAM_TIMEOUT_SECONDS"],
    )
