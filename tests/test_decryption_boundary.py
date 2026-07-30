"""Direct tests against the Finance Decryption Service and the HE engine.

The end-to-end suite exercises these tiers through the application API, which
only ever sends them well-formed input. These tests talk to them directly and
send deliberately broken evidence, because the guarantee that matters is what
the decryption service does when the caller is *not* the honest API: it must
re-verify everything from first principles before the secret key is unsealed.

Each case builds a complete, genuinely signed bundle for a batch reference that
has never been seen, then breaks exactly one thing. A refusal can therefore only
be attributed to the thing that was broken, and never to a stale signature or to
the idempotency guard.
"""

from __future__ import annotations

import base64
import copy
import os
import secrets
from decimal import Decimal
from typing import Any, Callable

import pytest
import requests

from awana_common.canonical import batch_ciphertext_hash, canonical_bytes, money_str
from awana_common.payroll import calculate_payroll
from awana_common.sealbridge import SealBridge
from awana_common.signing import generate_signing_key, sign_payload
from tests.harness.data import SyntheticEmployee, build_inputs

pytestmark = [pytest.mark.integration, pytest.mark.slow]

DECRYPTION = os.environ.get("DECRYPTION_SERVICE_URL", "http://127.0.0.1:8003")
HE_ENGINE = os.environ.get("HE_ENGINE_URL", "http://127.0.0.1:8002")
PACKING_VERSION = "ckks-8192-block16-v1"


def service_headers() -> dict[str, str]:
    return {"X-Service-Token": os.environ["SERVICE_TOKEN"]}


@pytest.fixture(scope="module")
def evidence(live_stack, credentials, portal_session) -> dict[str, Any]:
    """A factory for honestly signed decryption bundles.

    Built the way the HR browser builds one -- encrypt with the published public
    key, hash, sign with the HR Checker's real key -- but for batch references
    the application API has never issued. That isolates the decryption service's
    own checks from anything the API might have done first.
    """
    _, passphrase = credentials
    checker = portal_session.hr_checker

    context = checker.crypto_context()
    employees = [
        SyntheticEmployee(
            employee_id=9001 + index,
            employee_no=f"DEC-{index:03d}",
            name=f"Boundary Probe {index}",
        )
        for index in range(3)
    ]
    calculations = [calculate_payroll(row) for row in build_inputs(employees, seed=4242)]
    control_total = sum((row.net_pay for row in calculations), Decimal("0.00"))

    bridge = SealBridge(allow_secret_key=False, allow_keygen=False)
    try:
        bridge.load(
            paramsB64=context["params_b64"], publicKeyB64=context["public_key_b64"]
        )
        lines: list[dict[str, Any]] = []
        raw: list[tuple[int, bytes]] = []
        for row in calculations:
            encrypted = bridge.encrypt_components(row.to_slot_components())
            lines.append(
                {
                    "employee_id": row.employee_id,
                    "employee_no": row.employee_no,
                    "employee_name": row.employee_name,
                    "ciphertext_b64": encrypted["ciphertextB64"],
                }
            )
            raw.append((row.employee_id, base64.b64decode(encrypted["ciphertextB64"])))
    finally:
        bridge.close()

    # The HE engine produces the encrypted aggregate exactly as it does in a real
    # run, which also proves it accepts browser-produced ciphertext.
    computed = requests.post(
        f"{HE_ENGINE}/v1/compute/net-pay",
        json={
            "batch_uid": "PR-BOUNDARY-SEED",
            "key_version_uid": context["key_version_uid"],
            "lines": [
                {
                    "line_ref": str(line["employee_id"]),
                    "ciphertext_b64": line["ciphertext_b64"],
                }
                for line in lines
            ],
        },
        headers=service_headers(),
        timeout=600,
    )
    assert computed.status_code == 200, computed.text
    aggregate_b64 = computed.json()["aggregate"]["ciphertext_b64"]

    digest = batch_ciphertext_hash(raw)
    private_der = checker.signing_key(passphrase)
    material = checker.get("/api/v1/auth/signing-key")
    signer_id = int(checker.user["id"])
    maker_id = signer_id - 1 if signer_id > 1 else signer_id + 1

    def rebuild(batch_uid: str, **payload_overrides: Any) -> dict[str, Any]:
        payload = {
            "batch_uid": batch_uid,
            "ciphertext_hash": digest,
            "employee_ids": sorted(line["employee_id"] for line in lines),
            "key_version_uid": context["key_version_uid"],
            "line_count": len(lines),
            "maker_user_id": maker_id,
            "nonce": secrets.token_urlsafe(24),
            "packing_version": PACKING_VERSION,
            "period_month": 12,
            "period_year": 2045,
            "signed_control_total": money_str(control_total),
            "signer_user_id": signer_id,
            "stage": "hr_verification",
        }
        payload.update(payload_overrides)
        signature = sign_payload(private_der, canonical_bytes(payload))
        return {
            "batch_uid": batch_uid,
            "period_year": payload["period_year"],
            "period_month": payload["period_month"],
            "packing_version": payload["packing_version"],
            "key_version_uid": payload["key_version_uid"],
            "ciphertext_hash": payload["ciphertext_hash"],
            "signed_control_total": payload["signed_control_total"],
            "aggregate_ciphertext_b64": aggregate_b64,
            "requested_by": "boundary-test",
            "signature": {
                "stage": "hr_verification",
                "algorithm": "ECDSA_P256_SHA256_P1363",
                "signer_user_id": payload["signer_user_id"],
                "maker_user_id": payload["maker_user_id"],
                "nonce": payload["nonce"],
                "signer_public_key_b64": material["public_key_b64"],
                "signature_b64": base64.b64encode(signature).decode("ascii"),
                "canonical_payload": payload,
            },
            "lines": copy.deepcopy(lines),
        }

    return {
        "rebuild": rebuild,
        "control_total": control_total,
        "key_version_uid": context["key_version_uid"],
    }


def bundle(evidence: dict[str, Any], prefix: str, **overrides: Any) -> dict[str, Any]:
    """A correctly signed bundle under a batch reference never used before."""
    factory: Callable[..., dict[str, Any]] = evidence["rebuild"]
    return factory(f"PR-{prefix}-{secrets.token_hex(3)}", **overrides)


def submit(payload: dict[str, Any]) -> requests.Response:
    return requests.post(
        f"{DECRYPTION}/v1/batches/decrypt",
        json=payload,
        headers=service_headers(),
        timeout=600,
    )


class TestEvidenceIsCheckedBeforeTheKeyIsUsed:
    def test_a_valid_bundle_is_accepted_and_reconciles(self, evidence):
        """The control: everything below breaks exactly one part of this."""
        response = submit(bundle(evidence, "VALID"))
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["verified"] == {
            "ciphertext_hash": True,
            "key_version": True,
            "packing_version": True,
            "signature": True,
        }
        assert body["reconciliation"]["reconciled"] is True

    def test_a_tampered_ciphertext_is_rejected(self, evidence):
        payload = bundle(evidence, "TAMPER")
        raw = bytearray(base64.b64decode(payload["lines"][0]["ciphertext_b64"]))
        raw[len(raw) // 2] ^= 0xFF
        payload["lines"][0]["ciphertext_b64"] = base64.b64encode(bytes(raw)).decode()

        response = submit(payload)
        assert response.status_code == 422, response.text
        assert response.json()["error"]["code"] == "ciphertext_hash_mismatch"

    def test_a_reordered_batch_is_rejected(self, evidence):
        """Swapping two employees' ciphertexts must change the digest."""
        payload = bundle(evidence, "SWAP")
        first, second = payload["lines"][0], payload["lines"][1]
        first["ciphertext_b64"], second["ciphertext_b64"] = (
            second["ciphertext_b64"],
            first["ciphertext_b64"],
        )
        response = submit(payload)
        assert response.status_code == 422, response.text
        assert response.json()["error"]["code"] == "ciphertext_hash_mismatch"

    def test_a_dropped_line_is_rejected(self, evidence):
        payload = bundle(evidence, "DROP")
        payload["lines"] = payload["lines"][:-1]
        response = submit(payload)
        assert response.status_code == 422, response.text
        assert response.json()["error"]["code"] in {
            "ciphertext_hash_mismatch",
            "signature_invalid",
        }

    def test_a_forged_signature_is_rejected(self, evidence):
        payload = bundle(evidence, "FORGE")
        payload["signature"]["signature_b64"] = base64.b64encode(
            secrets.token_bytes(64)
        ).decode()
        response = submit(payload)
        assert response.status_code == 422, response.text
        assert response.json()["error"]["code"] == "signature_invalid"

    def test_a_substituted_signer_key_is_rejected(self, evidence):
        """A self-consistent bundle signed with the attacker's own key.

        This is the case a signature check alone cannot catch: the attacker
        signs the real payload with a key they generated, so verification
        succeeds against the key they supplied. Only attributing that key to
        the named signer refuses it, which is what
        `bank_authorised_signer` exists for.
        """
        payload = bundle(evidence, "KEYSUB")
        private_der, public_der = generate_signing_key()
        forged = sign_payload(
            private_der, canonical_bytes(payload["signature"]["canonical_payload"])
        )
        payload["signature"]["signature_b64"] = base64.b64encode(forged).decode()
        payload["signature"]["signer_public_key_b64"] = base64.b64encode(
            public_der
        ).decode()

        response = submit(payload)
        assert response.status_code == 422, response.text
        assert response.json()["error"]["code"] in {
            "signer_key_mismatch",
            "unknown_signer",
        }

    def test_an_unregistered_signer_is_rejected(self, evidence):
        """A signer this service has never been told about cannot approve."""
        payload = bundle(evidence, "NOSIGNER", signer_user_id=987_654)
        private_der, public_der = generate_signing_key()
        forged = sign_payload(
            private_der, canonical_bytes(payload["signature"]["canonical_payload"])
        )
        payload["signature"]["signature_b64"] = base64.b64encode(forged).decode()
        payload["signature"]["signer_public_key_b64"] = base64.b64encode(
            public_der
        ).decode()
        payload["signature"]["signer_user_id"] = 987_654

        response = submit(payload)
        assert response.status_code == 422, response.text
        assert response.json()["error"]["code"] == "unknown_signer"

    def test_an_unknown_key_version_is_rejected(self, evidence):
        # Signed *with* the wrong key version, so the signature is valid and the
        # only defect is that the service does not hold that version.
        payload = bundle(evidence, "KEYVER", key_version_uid="kv-does-not-exist")
        response = submit(payload)
        assert response.status_code == 422, response.text
        assert response.json()["error"]["code"] == "unknown_key_version"

    def test_a_packing_version_mismatch_is_rejected(self, evidence):
        payload = bundle(evidence, "PACK", packing_version="ckks-8192-block32-v9")
        response = submit(payload)
        assert response.status_code == 422, response.text
        assert response.json()["error"]["code"] == "packing_version_mismatch"

    def test_an_inflated_control_total_is_rejected(self, evidence):
        """The classic fraud: approve a small total, pay out a large one.

        Signed with the inflated figure, so the signature itself is valid. Only
        reconciliation against what the ciphertext actually decrypts to can
        catch this, which is precisely why that check exists.
        """
        inflated = money_str(evidence["control_total"] * Decimal("10"))
        payload = bundle(evidence, "TOTAL", signed_control_total=inflated)
        response = submit(payload)
        assert response.status_code == 422, response.text
        assert response.json()["error"]["code"] in {
            "reconciliation_failed",
            "control_total_mismatch",
        }

    def test_the_service_token_is_required(self, evidence):
        response = requests.post(
            f"{DECRYPTION}/v1/batches/decrypt",
            json=bundle(evidence, "NOAUTH"),
            timeout=120,
        )
        assert response.status_code in (401, 403)


class TestIdempotency:
    def test_an_identical_replay_returns_the_first_verdict(self, evidence):
        payload = bundle(evidence, "REPLAY")
        first = submit(payload)
        assert first.status_code == 200, first.text
        assert first.json()["reconciliation"]["reconciled"] is True

        second = submit(payload)
        assert second.status_code == 200, second.text
        assert second.json().get("already_decrypted") is True

    def test_a_settled_batch_cannot_be_relabelled(self, evidence):
        """Idempotency must not become a way to restate a settled batch.

        Replaying the original ciphertext under a different control total once
        returned the cached success. It is now refused: a correction has to go
        through void-and-replace, which leaves an audit trail.
        """
        payload = bundle(evidence, "SETTLED")
        assert submit(payload).status_code == 200

        relabelled = copy.deepcopy(payload)
        relabelled["signed_control_total"] = money_str(
            evidence["control_total"] + Decimal("1000.00")
        )
        response = submit(relabelled)
        assert response.status_code == 422, response.text
        assert response.json()["error"]["code"] in {
            "settled_batch_mismatch",
            "signature_invalid",
        }


class TestHeEngineRejections:
    def test_a_wrong_key_version_is_rejected(self, live_stack, portal_session):
        context = portal_session.hr_checker.crypto_context()
        assert context["key_version_uid"] != "kv-not-the-loaded-one"
        response = requests.post(
            f"{HE_ENGINE}/v1/compute/net-pay",
            json={
                "batch_uid": "PR-ENGINE-0001",
                "key_version_uid": "kv-not-the-loaded-one",
                "lines": [{"line_ref": "1", "ciphertext_b64": "AAAA"}],
            },
            headers=service_headers(),
            timeout=120,
        )
        assert response.status_code >= 400
        assert response.json()["error"]["code"] in {
            "key_version_mismatch",
            "ciphertext_rejected",
            "validation_failed",
        }

    def test_a_corrupt_ciphertext_is_rejected(self, live_stack, portal_session):
        context = portal_session.hr_checker.crypto_context()
        response = requests.post(
            f"{HE_ENGINE}/v1/compute/net-pay",
            json={
                "batch_uid": "PR-ENGINE-0002",
                "key_version_uid": context["key_version_uid"],
                "lines": [
                    {
                        "line_ref": "1",
                        "ciphertext_b64": base64.b64encode(
                            secrets.token_bytes(4096)
                        ).decode(),
                    }
                ],
            },
            headers=service_headers(),
            timeout=300,
        )
        assert response.status_code >= 400
        assert response.json()["error"]["code"] in {
            "ciphertext_rejected",
            "seal_bridge_error",
            "validation_failed",
        }

    def test_the_engine_publishes_no_secret_key(self, live_stack):
        response = requests.get(
            f"{HE_ENGINE}/v1/context", headers=service_headers(), timeout=120
        )
        assert response.status_code == 200
        body = response.json()
        assert body.get("capabilities", {}).get("decrypt") in (False, None)
        assert "secret" not in response.text.lower()
