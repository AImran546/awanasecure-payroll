"""A headless client that does exactly what the HR browser does.

This is the test and benchmark stand-in for the React portal: it holds the
plaintext draft in process memory, encrypts every line with the CKKS public key
before transmission, unwraps the signer's ECDSA key with the signing passphrase,
signs the canonical batch payload and posts only ciphertext plus authorised
metadata.

Because it goes through the real HTTP API with real cookies, CSRF headers, real
signatures and the real SEAL worker, a green end-to-end test here means the
deployed system works -- not that a mock was satisfied.
"""

from __future__ import annotations

import base64
import os
import time
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any

import requests

from awana_common.canonical import batch_ciphertext_hash, canonical_bytes, money_str
from awana_common.payroll import PayrollCalculation
from awana_common.sealbridge import SealBridge
from awana_common.signing import sign_payload, unwrap_signing_key

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_API = os.environ.get("API_URL", "http://127.0.0.1:8001")

# Login and step-up share a real "10 per minute" limit. On a fast machine the
# suite reaches it, so the client waits for the window to reopen instead of
# failing. The limit itself is never relaxed for tests; test_zz_rate_limiting
# calls the endpoint directly to prove it still fires.
THROTTLED_PATHS = ("/api/v1/auth/login", "/api/v1/auth/step-up")
THROTTLE_WAIT_SECONDS = 75


class ApiError(RuntimeError):
    def __init__(self, status: int, code: str, message: str, body: Any = None) -> None:
        super().__init__(f"{status} {code}: {message}")
        self.status = status
        self.code = code
        self.body = body


@dataclass
class Timings:
    """Wall-clock measurements a benchmark cares about, in milliseconds."""

    encrypt_ms: float = 0.0
    sign_ms: float = 0.0
    submit_ms: float = 0.0
    evaluate_ms: float = 0.0
    decrypt_ms: float = 0.0
    total_ms: float = 0.0
    ciphertext_bytes: int = 0
    aggregate_ciphertext_bytes: int = 0
    extra: dict[str, Any] = field(default_factory=dict)


def unwrap(body: Any, *keys: str) -> Any:
    """Unwraps a single-envelope response such as ``{"batch": {...}}``.

    The API envelopes some resources and returns others bare. Rather than make
    every call site remember which is which, unwrap when the envelope is the
    only key present.
    """
    if isinstance(body, dict):
        for key in keys:
            if key in body and isinstance(body[key], dict):
                return body[key]
    return body


class PortalClient:
    """One authenticated session against the payroll API."""

    def __init__(self, base_url: str = DEFAULT_API, *, timeout: int = 300) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.user: dict[str, Any] | None = None
        self._password: str | None = None

    # -- plumbing ----------------------------------------------------------

    def _headers(self, method: str) -> dict[str, str]:
        headers = {"Accept": "application/json"}
        if method.upper() not in {"GET", "HEAD", "OPTIONS"}:
            csrf = self.session.cookies.get("csrf_access_token")
            if csrf:
                headers["X-CSRF-TOKEN"] = csrf
        return headers

    def request(self, method: str, path: str, **kwargs) -> Any:
        url = path if path.startswith("http") else f"{self.base_url}{path}"
        headers = {**self._headers(method), **kwargs.pop("headers", {})}
        give_up_at = time.monotonic() + THROTTLE_WAIT_SECONDS
        while True:
            response = self.session.request(
                method, url, headers=headers, timeout=self.timeout, **kwargs
            )
            throttled = response.status_code == 429 and url.endswith(THROTTLED_PATHS)
            if not throttled or time.monotonic() >= give_up_at:
                break
            time.sleep(5)
        if response.status_code == 204 or not response.content:
            return None
        try:
            body = response.json()
        except ValueError:
            body = {"raw": response.text}
        if response.status_code >= 400:
            error = body.get("error", {}) if isinstance(body, dict) else {}
            raise ApiError(
                response.status_code,
                error.get("code", "unknown"),
                error.get("message", response.text[:200]),
                body,
            )
        return body

    def get(self, path: str, **kwargs) -> Any:
        return self.request("GET", path, **kwargs)

    def post(self, path: str, json: Any = None, **kwargs) -> Any:
        return self.request("POST", path, json=json, **kwargs)

    def patch(self, path: str, json: Any = None, **kwargs) -> Any:
        return self.request("PATCH", path, json=json, **kwargs)

    # -- identity ----------------------------------------------------------

    def login(self, username: str, password: str) -> dict[str, Any]:
        body = self.post(
            "/api/v1/auth/login", {"username": username, "password": password}
        )
        self._password = password
        self.user = body.get("user", body)
        return body

    def logout(self) -> None:
        try:
            self.post("/api/v1/auth/logout")
        except ApiError:
            pass
        self.session.cookies.clear()
        self.user = None
        self._password = None

    def me(self) -> dict[str, Any]:
        return self.get("/api/v1/auth/me")

    def step_up(self, action: str, batch_uid: str | None = None) -> str:
        if self._password is None:
            raise RuntimeError("step_up requires a logged-in client")
        payload: dict[str, Any] = {"password": self._password, "action": action}
        if batch_uid is not None:
            payload["batch_uid"] = batch_uid
        return self.post("/api/v1/auth/step-up", payload)["nonce"]

    # -- browser-equivalent cryptography ----------------------------------

    def crypto_context(self) -> dict[str, Any]:
        return self.get("/api/v1/system/crypto-context")

    def encryption_bridge(self) -> tuple[SealBridge, dict[str, Any]]:
        """A SEAL session holding the PUBLIC key only, like the browser."""
        context = self.crypto_context()
        for key in context:
            assert "secret" not in key.lower() and "private" not in key.lower(), (
                f"the API published a field named {key!r} to a browser context"
            )
        bridge = SealBridge(allow_secret_key=False, allow_keygen=False)
        bridge.load(
            paramsB64=context["params_b64"], publicKeyB64=context["public_key_b64"]
        )
        return bridge, context

    def signing_key(self, passphrase: str) -> bytes:
        material = self.get("/api/v1/auth/signing-key")
        return unwrap_signing_key(
            base64.b64decode(material["wrapped_b64"]),
            passphrase,
            base64.b64decode(material["salt_b64"]),
            iterations=material["iterations"],
        )


@dataclass
class SignedBatch:
    batch_uid: str
    ciphertext_hash: str
    control_total: Decimal
    line_ciphertexts: dict[int, bytes]
    timings: Timings


class HrWorkflow:
    """Maker -> Checker handoff inside one trusted HR browser session."""

    def __init__(self, maker: PortalClient, checker: PortalClient) -> None:
        self.maker = maker
        self.checker = checker

    def create_batch(
        self, *, year: int, month: int, budget: Decimal | None = None
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"period_year": year, "period_month": month}
        if budget is not None:
            payload["budget_amount"] = money_str(budget)
        return unwrap(self.maker.post("/api/v1/payroll/batches", payload), "batch")

    def submit_for_check(self, batch_uid: str, employee_ids: list[int]) -> dict[str, Any]:
        return self.maker.post(
            f"/api/v1/payroll/batches/{batch_uid}/submit-for-check",
            {"employee_ids": employee_ids},
        )

    def verify_and_sign(
        self,
        batch: dict[str, Any],
        calculations: list[PayrollCalculation],
        *,
        signing_passphrase: str,
    ) -> SignedBatch:
        """Encrypt, hash, sign and submit -- the FR5/FR6 step."""
        started = time.perf_counter()
        timings = Timings()

        batch_uid = batch["batch_uid"]
        maker = (batch.get("actors") or {}).get("hr_maker") or {}
        maker_user_id = maker.get("user_id")
        if maker_user_id is None:
            raise RuntimeError(
                "The batch has no HR Maker recorded; submit it for checking first."
            )

        bridge, context = self.checker.encryption_bridge()
        try:
            encrypt_started = time.perf_counter()
            ciphertexts: dict[int, bytes] = {}
            payload_lines: list[dict[str, str]] = []
            for row in calculations:
                result = bridge.encrypt_components(row.to_slot_components())
                raw = base64.b64decode(result["ciphertextB64"])
                ciphertexts[row.employee_id] = raw
                payload_lines.append(
                    {
                        "employee_id": row.employee_id,
                        "ciphertext_b64": result["ciphertextB64"],
                    }
                )
                timings.ciphertext_bytes += len(raw)
            timings.encrypt_ms = (time.perf_counter() - encrypt_started) * 1000
        finally:
            bridge.close()

        digest = batch_ciphertext_hash(list(ciphertexts.items()))
        total = Decimal("0.00")
        for row in calculations:
            total += row.net_pay

        nonce = self.checker.step_up("batch.verify_and_sign", batch_uid)

        canonical_payload = {
            "batch_uid": batch_uid,
            "ciphertext_hash": digest,
            "employee_ids": sorted(ciphertexts),
            "key_version_uid": context["key_version_uid"],
            "line_count": len(calculations),
            "maker_user_id": int(maker_user_id),
            "nonce": nonce,
            "packing_version": context["packing_version"],
            "period_month": batch["period_month"],
            "period_year": batch["period_year"],
            "signed_control_total": money_str(total),
            "signer_user_id": self.checker.user["id"],
            "stage": "hr_verification",
        }

        sign_started = time.perf_counter()
        private_der = self.checker.signing_key(signing_passphrase)
        signature = sign_payload(private_der, canonical_bytes(canonical_payload))
        del private_der
        timings.sign_ms = (time.perf_counter() - sign_started) * 1000

        submit_started = time.perf_counter()
        response = self.checker.post(
            f"/api/v1/payroll/batches/{batch_uid}/sign",
            {
                "step_up_nonce": nonce,
                "signed_control_total": money_str(total),
                "ciphertext_hash": digest,
                "canonical_payload": canonical_payload,
                "signature_b64": base64.b64encode(signature).decode("ascii"),
                "lines": payload_lines,
            },
        )
        timings.submit_ms = (time.perf_counter() - submit_started) * 1000
        computation = (response or {}).get("computation", {})
        timings.evaluate_ms = float(computation.get("total_ms", 0.0) or 0.0)
        timings.aggregate_ciphertext_bytes = int(
            computation.get("aggregate_bytes", 0) or 0
        )
        timings.total_ms = (time.perf_counter() - started) * 1000

        return SignedBatch(
            batch_uid=batch_uid,
            ciphertext_hash=digest,
            control_total=total,
            line_ciphertexts=ciphertexts,
            timings=timings,
        )


class FinanceWorkflow:
    """Finance Maker -> Checker -> Approver -> decrypt -> release."""

    def __init__(
        self,
        maker: PortalClient,
        checker: PortalClient,
        approver: PortalClient,
    ) -> None:
        self.maker = maker
        self.checker = checker
        self.approver = approver

    def review(self, client: PortalClient, batch_uid: str) -> dict[str, Any]:
        return unwrap(
            client.get(f"/api/v1/finance/batches/{batch_uid}/review"), "review", "batch"
        )

    def maker_review(self, batch_uid: str, *, comment: str = "Within budget.") -> Any:
        return self.maker.post(
            f"/api/v1/finance/batches/{batch_uid}/maker-review",
            {"decision": "approve", "comment": comment},
        )

    def checker_approve(self, batch_uid: str, *, comment: str = "Second approval.") -> Any:
        return self.checker.post(
            f"/api/v1/finance/batches/{batch_uid}/checker-approve",
            {"decision": "approve", "comment": comment},
        )

    def approver_authorise(self, batch_uid: str) -> Any:
        nonce = self.approver.step_up("batch.finance_approver_authorise", batch_uid)
        return self.approver.post(
            f"/api/v1/finance/batches/{batch_uid}/approver-authorise",
            {"step_up_nonce": nonce, "comment": "Authorised for controlled decryption."},
        )

    def decrypt(self, batch_uid: str) -> dict[str, Any]:
        nonce = self.approver.step_up("batch.decrypt_inside_boundary", batch_uid)
        started = time.perf_counter()
        body = self.approver.post(
            f"/api/v1/finance/batches/{batch_uid}/decrypt", {"step_up_nonce": nonce}
        )
        body = body or {}
        body["_client_elapsed_ms"] = (time.perf_counter() - started) * 1000
        return body

    def release(self, batch_uid: str) -> dict[str, Any]:
        return self.approver.post(f"/api/v1/finance/batches/{batch_uid}/release", {})

    def payslips(self, batch_uid: str) -> dict[str, Any]:
        """Normalises the report envelope to a flat ``{"payslips": [...]}``."""
        body = self.approver.get(f"/api/v1/reports/batches/{batch_uid}/payslips")
        inner = body.get("payslips")
        if isinstance(inner, dict):
            merged = {**body, **inner}
            merged["payslips"] = inner.get("payslips", [])
            return merged
        return body
