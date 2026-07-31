"""HTTP surface of the Finance Decryption Service (build contract, section 8).

Two blueprints: ``/health`` is open so an orchestrator can probe the process,
and everything under ``/v1`` is behind a constant-time ``X-Service-Token``
check. There is deliberately no route that returns the CKKS secret key, and
``tests/test_decrypt_flow.py`` proves it by walking ``app.url_map``.

The evidence bundle accepted by ``POST /v1/batches/decrypt``::

    {
      "batch_uid": "PR-2026-07-0001",
      "period_year": 2026,
      "period_month": 7,
      "key_version_uid": "kv-20260726-a1b2c3d4",
      "packing_version": "ckks-8192-block16-v1",
      "ciphertext_hash": "<64 hex>",
      "signed_control_total": "51615.45",
      "aggregate_ciphertext_b64": "<SEAL base64>",
      "requested_by": "finance.approver",
      "signature": {
        "stage": "hr_verification",
        "maker_user_id": 2,
        "signer_user_id": 3,
        "nonce": "<step-up nonce>",
        "signature_b64": "<88 chars>",
        "signer_public_key_b64": "<SPKI base64>"
      },
      "lines": [
        {"employee_id": 1, "employee_no": "E001", "employee_name": "...",
         "department": "...", "position": "...",
         "bank_name": "...", "bank_account_last4": "4321",
         "ciphertext_b64": "<SEAL base64>"}
      ]
    }

The service does not trust any of it. It recomputes the ciphertext hash from
the ciphertext it was actually handed, rebuilds the canonical signing payload
from the individual fields rather than accepting a pre-built blob, and checks
the key version, all before a secret key is unsealed.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import time
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any

import requests
from flask import Blueprint, current_app, jsonify, request
from sqlalchemy import delete, select, text

from app import keystore, signers, reports
from app.models import (
    BankDecryptionEvent,
    BankPaymentInstruction,
    BankPayslip,
    DecryptionOutcome,
    KeyStatus,
    db_session,
)
from app.reconcile import reconcile
from awana_common.canonical import (
    batch_ciphertext_hash,
    canonical_bytes,
    canonical_json,
    money_str,
    sha256_hex,
)
from awana_common.errors import (
    ConflictError,
    NotFoundError,
    UnauthorizedError,
    UpstreamError,
    ValidationError,
)
from awana_common.signing import verify_payload
from awana_common.slots import PACKING_VERSION

#: The stage of the four-eyes chain whose signature covers the ciphertext.
SIGNING_STAGE = "hr_verification"

health_bp = Blueprint("health", __name__)
bp = Blueprint("v1", __name__, url_prefix="/v1")


def utcnow() -> datetime:
    return datetime.now(tz=timezone.utc)


# -- request helpers -------------------------------------------------------


def _body() -> dict[str, Any]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValidationError("A JSON object body is required.", code="invalid_body")
    return payload


def _text(body: dict[str, Any], key: str, *, max_length: int) -> str:
    value = body.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{key} is required.", code="field_required")
    value = value.strip()
    if len(value) > max_length:
        raise ValidationError(f"{key} is too long.", code="field_too_long")
    return value


def _int(body: dict[str, Any], key: str, *, low: int, high: int) -> int:
    value = body.get(key)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{key} must be an integer.", code="field_invalid")
    if not low <= value <= high:
        raise ValidationError(f"{key} is out of range.", code="field_out_of_range")
    return value


def _decimal(body: dict[str, Any], key: str) -> Decimal:
    """Money crosses this boundary as a string; a float here is a defect."""
    value = body.get(key)
    if not isinstance(value, str):
        raise ValidationError(
            f"{key} must be a decimal string, not a number.",
            code="money_must_be_string",
        )
    try:
        amount = Decimal(value.strip())
    except InvalidOperation as exc:
        raise ValidationError(
            f"{key} is not a valid decimal amount.", code="field_invalid"
        ) from exc
    if not amount.is_finite():
        raise ValidationError(
            f"{key} is not a valid decimal amount.", code="field_invalid"
        )
    return amount


def _b64_bytes(value: Any, *, field: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValidationError(f"{field} is required.", code="field_required")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValidationError(
            f"{field} is not valid base64.", code="invalid_ciphertext_encoding"
        ) from exc


@bp.before_request
def _require_service_token() -> None:
    expected = str(current_app.config["SERVICE_TOKEN"])
    provided = request.headers.get("X-Service-Token", "")
    if not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
        raise UnauthorizedError(
            "A valid service token is required.", code="service_token_invalid"
        )


# -- health ----------------------------------------------------------------


@health_bp.get("/health")
def health():
    """Liveness, plus what this service can currently do. No key bytes.

    The three states are kept apart on purpose, because an orchestrator uses
    this to decide whether to start anything that depends on us:

      * database unreachable            -> 503, genuinely not serving
      * reachable, schema not migrated  -> 200, "pending"
      * reachable and migrated          -> 200, with the active key version

    Collapsing the middle case into 503 deadlocks a fresh deployment: the
    schema is created by a migration job, the job cannot run until the stack is
    up, and the stack will not come up until this endpoint says 200.
    """
    active: dict[str, Any] | None = None
    schema = "ready"
    database = "ok"
    status = "ok"

    session = db_session()
    try:
        # Connectivity first, and on its own. This is the only condition that
        # justifies reporting the service as not serving.
        session.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001 - health must answer even when the DB is down
        database = "unavailable"
        status = "degraded"
    else:
        try:
            version = keystore.active_version(session)
            active = keystore.version_summary(version) if version is not None else None
            if active is None:
                schema = "no-active-key"
        except Exception:  # noqa: BLE001 - almost always "not migrated yet"
            session.rollback()
            schema = "pending-migration"

    return (
        jsonify(
            {
                "service": "awanasecure-decryption-service",
                "status": status,
                "database": database,
                "schema": schema,
                "packing_version": PACKING_VERSION,
                "active_key_version": active,
            }
        ),
        200 if status == "ok" else 503,
    )


# -- key material ----------------------------------------------------------


@bp.get("/keys/active")
def active_key():
    session = db_session()
    version = keystore.require_active_version(session)
    return jsonify(keystore.public_material(version)), 200


@bp.get("/keys/evaluation")
def evaluation_key():
    session = db_session()
    version = keystore.require_active_version(session)
    return jsonify(keystore.evaluation_material(version)), 200


@bp.get("/keys")
def list_keys():
    session = db_session()
    versions = keystore.all_versions(session)
    return (
        jsonify(
            {
                "count": len(versions),
                "key_versions": [keystore.version_summary(v) for v in versions],
            }
        ),
        200,
    )


@bp.post("/keys/rotate")
def rotate_key():
    body = _body()
    actor = _text(body, "actor", max_length=80)
    reason = _text(body, "reason", max_length=500)

    session = db_session()
    previous, current = keystore.rotate(session, actor=actor, reason=reason)
    session.commit()
    return (
        jsonify(
            {
                "rotated": True,
                "previous": (
                    keystore.version_summary(previous) if previous is not None else None
                ),
                "active": keystore.public_material(current),
            }
        ),
        201,
    )



# -- authorised signers ----------------------------------------------------


@bp.post("/signers")
def register_signer():
    """Registers a signer's approval public key.

    Called by the application API when a user creates or rotates their signing
    key, and on a backfill sweep at API start-up. Registration is what lets
    decrypt_batch treat a signature as a statement about a person rather than
    about whichever key arrived alongside it.
    """
    body = _body()
    signer_user_id = _int(body, "signer_user_id", low=1, high=2**31 - 1)
    username = _text(body, "username", max_length=50)
    role_code = _text(body, "role_code", max_length=40)
    public_key = _b64_bytes(body.get("public_key_b64"), field="public_key_b64")

    session = db_session()
    row, rotated = signers.register(
        session,
        signer_user_id=signer_user_id,
        username=username,
        role_code=role_code,
        public_key_spki=public_key,
        note=_optional_text(body.get("note"), 200),
    )
    session.commit()
    return jsonify({"registered": True, "rotated": rotated, "signer": signers.summary(row)}), 200


@bp.get("/signers")
def list_signers():
    """Metadata for every registered signer. Public keys are not echoed."""
    from app.models import BankAuthorisedSigner
    from sqlalchemy import select as _select

    session = db_session()
    rows = (
        session.execute(
            _select(BankAuthorisedSigner).order_by(
                BankAuthorisedSigner.signer_user_id, BankAuthorisedSigner.id.desc()
            )
        )
        .scalars()
        .all()
    )
    return jsonify({"count": len(rows), "signers": [signers.summary(r) for r in rows]}), 200


@bp.post("/signers/<int:signer_user_id>/revoke")
def revoke_signer(signer_user_id: int):
    session = db_session()
    revoked = signers.revoke(session, signer_user_id=signer_user_id)
    session.commit()
    return jsonify({"revoked": revoked}), 200


# -- decryption ------------------------------------------------------------


def _record_event(
    session,
    *,
    batch_uid: str,
    outcome: str,
    error_code: str | None = None,
    key_version_uid: str | None = None,
    packing_version: str | None = None,
    line_count: int = 0,
    ciphertext_hash: str | None = None,
    signed_control_total: Decimal | None = None,
    reconciliation=None,
    requested_by: str | None = None,
    duration_ms: float | None = None,
    detail: dict[str, Any] | None = None,
) -> BankDecryptionEvent:
    event = BankDecryptionEvent(
        batch_uid=batch_uid[:40],
        key_version_uid=key_version_uid,
        packing_version=packing_version,
        outcome=outcome,
        error_code=error_code,
        line_count=line_count,
        ciphertext_hash=ciphertext_hash,
        signed_control_total=signed_control_total,
        decrypted_total=(
            Decimal(reconciliation.decrypted_total)
            if reconciliation is not None and reconciliation.decrypted_total != "nan"
            else None
        ),
        delta=(
            Decimal(reconciliation.delta)
            if reconciliation is not None and reconciliation.delta != "nan"
            else None
        ),
        tolerance=Decimal(reconciliation.tolerance) if reconciliation else None,
        reconciled=reconciliation.reconciled if reconciliation else None,
        reconcile_reason=reconciliation.reason if reconciliation else None,
        requested_by=(requested_by or "unknown")[:80],
        duration_ms=Decimal(f"{duration_ms:.3f}") if duration_ms is not None else None,
        detail=detail or {},
    )
    session.add(event)
    session.flush()
    return event


def _reject(session, *, code: str, message: str, **event_fields: Any) -> ValidationError:
    """Records the refusal and commits it, then hands back the error to raise.

    The commit is explicit because the error handler answers 4xx and the
    after-request hook only commits successful responses -- a refusal that
    disappeared with the rollback would be exactly the evidence an auditor
    came for.
    """
    _record_event(
        session,
        outcome=DecryptionOutcome.REJECTED.value,
        error_code=code,
        **event_fields,
    )
    session.commit()
    return ValidationError(message, code=code)


def _parse_lines(body: dict[str, Any]) -> list[dict[str, Any]]:
    raw = body.get("lines")
    if not isinstance(raw, list) or not raw:
        raise ValidationError(
            "At least one payroll line is required.", code="empty_batch"
        )
    limit = int(current_app.config["MAX_BATCH_LINES"])
    if len(raw) > limit:
        raise ValidationError(
            f"A batch may not exceed {limit} lines.", code="batch_too_large"
        )

    lines: list[dict[str, Any]] = []
    seen: set[int] = set()
    for index, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValidationError(
                f"Line {index} is not an object.", code="field_invalid"
            )
        employee_id = item.get("employee_id")
        if isinstance(employee_id, bool) or not isinstance(employee_id, int):
            raise ValidationError(
                f"Line {index} has no integer employee_id.", code="field_invalid"
            )
        if employee_id in seen:
            raise ValidationError(
                f"Employee {employee_id} appears twice in the batch.",
                code="duplicate_employee",
            )
        seen.add(employee_id)
        lines.append(
            {
                "employee_id": employee_id,
                "ciphertext_b64": item.get("ciphertext_b64"),
                "ciphertext": _b64_bytes(
                    item.get("ciphertext_b64"), field=f"lines[{index}].ciphertext_b64"
                ),
                "employee_no": _optional_text(item.get("employee_no"), 30),
                "employee_name": _optional_text(item.get("employee_name"), 100),
                "department": _optional_text(item.get("department"), 100),
                "position": _optional_text(item.get("position"), 100),
                "bank_name": _optional_text(item.get("bank_name"), 80),
                "bank_account_last4": _optional_text(item.get("bank_account_last4"), 4),
            }
        )
    return lines


def _optional_text(value: Any, max_length: int) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text[:max_length] or None


def _signing_payload(
    *,
    batch_uid: str,
    ciphertext_hash: str,
    employee_ids: list[int],
    key_version_uid: str,
    line_count: int,
    packing_version: str,
    period_month: int,
    period_year: int,
    signed_control_total: Decimal,
    signature: dict[str, Any],
) -> dict[str, Any]:
    """Rebuilds the payload of build-contract section 5 from first principles.

    Verifying a caller-supplied ``canonical_payload`` would only prove that the
    caller can sign its own JSON. Rebuilding it here means the signature is
    checked against the ciphertext hash *this service computed* and the control
    total it is about to reconcile.
    """
    return {
        "batch_uid": batch_uid,
        "ciphertext_hash": ciphertext_hash,
        "employee_ids": sorted(employee_ids),
        "key_version_uid": key_version_uid,
        "line_count": line_count,
        "maker_user_id": _int(signature, "maker_user_id", low=1, high=2**31 - 1),
        "nonce": _text(signature, "nonce", max_length=128),
        "packing_version": packing_version,
        "period_month": period_month,
        "period_year": period_year,
        "signed_control_total": money_str(signed_control_total),
        "signer_user_id": _int(signature, "signer_user_id", low=1, high=2**31 - 1),
        "stage": str(signature.get("stage") or SIGNING_STAGE),
    }


def _payload_agrees(supplied: Any, rebuilt: dict[str, Any]) -> bool | None:
    """Whether the caller's own copy of the signing payload matches ours.

    Recorded as evidence only. Verification never depends on it, so a payload
    that is not even canonicalisable is a ``False`` rather than a 500.
    """
    if not isinstance(supplied, dict):
        return None
    try:
        return canonical_json(supplied) == canonical_json(rebuilt)
    except Exception:  # noqa: BLE001 - malformed input is an answer, not a fault
        return False


@bp.post("/batches/decrypt")
def decrypt_batch():
    started = time.perf_counter()
    body = _body()
    session = db_session()

    batch_uid = _text(body, "batch_uid", max_length=40)
    key_version_uid = _text(body, "key_version_uid", max_length=64)
    packing_version = _text(body, "packing_version", max_length=40)
    supplied_hash = _text(body, "ciphertext_hash", max_length=64).lower()
    control_total = _decimal(body, "signed_control_total")
    period_year = _int(body, "period_year", low=2000, high=2999)
    period_month = _int(body, "period_month", low=1, high=12)
    requested_by = _optional_text(body.get("requested_by"), 80) or "unknown"
    aggregate_b64 = body.get("aggregate_ciphertext_b64")
    _b64_bytes(aggregate_b64, field="aggregate_ciphertext_b64")
    signature = body.get("signature")
    if not isinstance(signature, dict):
        raise ValidationError(
            "The HR Checker signature block is required.", code="field_required"
        )
    lines = _parse_lines(body)

    settled = _settled_decryption(session, batch_uid)
    if settled is not None:
        # Re-issuing the *same* authorised bundle must not mint a second set of
        # payslips, and must not unseal the key again. "Same" has to mean every
        # figure the first decision rested on, not merely the ciphertext hash:
        # a caller replaying the original ciphertext under an inflated control
        # total would otherwise be handed a success response it never earned.
        replayed_identically = (
            settled.ciphertext_hash == supplied_hash
            and Decimal(str(settled.signed_control_total)) == control_total
            and settled.key_version_uid == key_version_uid
            and settled.packing_version == packing_version
            and settled.line_count == len(lines)
        )
        if replayed_identically:
            payload = dict(settled.detail or {})
            payload["already_decrypted"] = True
            return jsonify(payload), 200
        raise _reject(
            session,
            code="settled_batch_mismatch",
            message=(
                "This batch has already been decrypted under different evidence. "
                "A correction must go through void-and-replace, not resubmission."
            ),
            batch_uid=batch_uid,
            key_version_uid=key_version_uid,
            packing_version=packing_version,
            line_count=len(lines),
            signed_control_total=control_total,
            ciphertext_hash=supplied_hash,
        )

    common = {
        "batch_uid": batch_uid,
        "key_version_uid": key_version_uid,
        "packing_version": packing_version,
        "line_count": len(lines),
        "requested_by": requested_by,
        "signed_control_total": control_total,
    }

    # (a) The hash is recomputed from the ciphertext actually supplied, so a
    #     substituted or reordered line cannot ride in behind a stale digest.
    recomputed_hash = batch_ciphertext_hash(
        [(line["employee_id"], line["ciphertext"]) for line in lines]
    )
    if not hmac.compare_digest(recomputed_hash, supplied_hash):
        raise _reject(
            session,
            code="ciphertext_hash_mismatch",
            message="The ciphertext does not match the hash that was signed.",
            ciphertext_hash=recomputed_hash,
            detail={"supplied_ciphertext_hash": supplied_hash},
            **common,
        )

    # (b) Signature over the payload this service rebuilt, not the one it was
    #     handed.
    payload = _signing_payload(
        batch_uid=batch_uid,
        ciphertext_hash=recomputed_hash,
        employee_ids=[line["employee_id"] for line in lines],
        key_version_uid=key_version_uid,
        line_count=len(lines),
        packing_version=packing_version,
        period_month=period_month,
        period_year=period_year,
        signed_control_total=control_total,
        signature=signature,
    )
    signer_public_key = _b64_bytes(
        signature.get("signer_public_key_b64"), field="signature.signer_public_key_b64"
    )
    signature_value = _b64_bytes(
        signature.get("signature_b64"), field="signature.signature_b64"
    )
    payload_agrees = _payload_agrees(body.get("canonical_payload"), payload)
    if not verify_payload(signer_public_key, canonical_bytes(payload), signature_value):
        raise _reject(
            session,
            code="signature_invalid",
            message="The HR Checker signature does not verify over this batch.",
            ciphertext_hash=recomputed_hash,
            detail={
                "stage": payload["stage"],
                "signer_user_id": payload["signer_user_id"],
                "supplied_payload_matches": payload_agrees,
                "payload_sha256": sha256_hex(canonical_bytes(payload)),
            },
            **common,
        )

    # (b2) Attribute the key to a person.
    #
    # The check above only proves the bundle is self-consistent: a caller who
    # signs with a key of their own satisfies it. The signature is a statement
    # about the HR Checker only if this service already knew that key belonged
    # to them, so it must have been registered through the API by someone who
    # authenticated as that user.
    attribution = signers.attribute(
        session,
        signer_user_id=payload["signer_user_id"],
        public_key_spki=signer_public_key,
    )
    if not attribution.trusted:
        raise _reject(
            session,
            code=attribution.code,
            message=attribution.message,
            ciphertext_hash=recomputed_hash,
            detail={
                "signer_user_id": payload["signer_user_id"],
                "supplied_key_fingerprint": signers.fingerprint(signer_public_key),
                "reason": attribution.code,
            },
            **common,
        )

    # (c) Key custody and circuit revision.
    version = keystore.version_by_uid(session, key_version_uid)
    if version is None or version.status == KeyStatus.REVOKED.value:
        raise _reject(
            session,
            code="unknown_key_version",
            message="This batch was encrypted under a key version this service does not hold.",
            ciphertext_hash=recomputed_hash,
            detail={"known": version is not None},
            **common,
        )
    if packing_version != version.packing_version or packing_version != PACKING_VERSION:
        raise _reject(
            session,
            code="packing_version_mismatch",
            message="The batch uses a slot packing this service cannot interpret.",
            ciphertext_hash=recomputed_hash,
            detail={
                "expected": version.packing_version,
                "service_packing_version": PACKING_VERSION,
            },
            **common,
        )

    # Only now does any secret key material exist in this process.
    with keystore.secret_session(
        version, timeout_seconds=float(current_app.config["SEAL_TIMEOUT_SECONDS"])
    ) as bridge:
        aggregate = bridge.decrypt_slots(aggregate_b64, count=1)
        outcome = reconcile(float(aggregate["values"][0]), control_total)

        if not outcome.reconciled:
            raise _reject(
                session,
                code="control_total_mismatch",
                message=(
                    "The decrypted aggregate does not reconcile with the signed "
                    "control total."
                ),
                ciphertext_hash=recomputed_hash,
                reconciliation=outcome,
                duration_ms=(time.perf_counter() - started) * 1000,
                detail={"reconciliation": outcome.as_metadata()},
                **common,
            )

        decrypted: list[BankPayslip] = []
        for line in lines:
            components = bridge.decrypt_components(line["ciphertext_b64"])["components"]
            decrypted.append(
                reports.build_payslip_row(
                    batch_uid=batch_uid,
                    period_year=period_year,
                    period_month=period_month,
                    key_version_uid=key_version_uid,
                    packing_version=packing_version,
                    employee_id=line["employee_id"],
                    components=components,
                    employee_no=line["employee_no"],
                    employee_name=line["employee_name"],
                    department=line["department"],
                    position=line["position"],
                    bank_name=line["bank_name"],
                    bank_account_last4=line["bank_account_last4"],
                )
            )

    session.execute(delete(BankPayslip).where(BankPayslip.batch_uid == batch_uid))
    session.add_all(decrypted)

    duration_ms = (time.perf_counter() - started) * 1000
    result = {
        "batch_uid": batch_uid,
        "key_version_uid": key_version_uid,
        "key_version_status": version.status,
        "packing_version": packing_version,
        "line_count": len(lines),
        "employee_count": len(decrypted),
        "ciphertext_hash": recomputed_hash,
        "verified": {
            "ciphertext_hash": True,
            "signature": True,
            "key_version": True,
            "packing_version": True,
        },
        "reconciliation": outcome.as_metadata(),
        "decrypted_at": utcnow().isoformat(),
        "duration_ms": round(duration_ms, 3),
    }
    _record_event(
        session,
        batch_uid=batch_uid,
        outcome=DecryptionOutcome.ACCEPTED.value,
        key_version_uid=key_version_uid,
        packing_version=packing_version,
        line_count=len(lines),
        ciphertext_hash=recomputed_hash,
        signed_control_total=control_total,
        reconciliation=outcome,
        requested_by=requested_by,
        duration_ms=duration_ms,
        detail=result,
    )
    session.commit()
    return jsonify(result), 200


def _settled_decryption(session, batch_uid: str) -> BankDecryptionEvent | None:
    return session.execute(
        select(BankDecryptionEvent)
        .where(
            BankDecryptionEvent.batch_uid == batch_uid,
            BankDecryptionEvent.outcome == DecryptionOutcome.ACCEPTED.value,
        )
        .order_by(BankDecryptionEvent.id.desc())
        .limit(1)
    ).scalar_one_or_none()


# -- authorised output -----------------------------------------------------


def _payslip_rows(session, batch_uid: str) -> list[BankPayslip]:
    rows = list(
        session.execute(
            select(BankPayslip)
            .where(BankPayslip.batch_uid == batch_uid)
            .order_by(BankPayslip.employee_id.asc())
        ).scalars()
    )
    if not rows:
        raise NotFoundError(
            "This batch has not been decrypted inside the boundary.",
            code="batch_not_decrypted",
        )
    return rows


@bp.get("/batches/<batch_uid>/payslips")
def batch_payslips(batch_uid: str):
    rows = _payslip_rows(db_session(), batch_uid)
    return jsonify(reports.payslip_bundle(batch_uid, rows)), 200


@bp.get("/batches/<batch_uid>/statutory")
def batch_statutory(batch_uid: str):
    rows = _payslip_rows(db_session(), batch_uid)
    return jsonify(reports.statutory_document(batch_uid, rows)), 200


@bp.get("/batches/<batch_uid>/register")
def batch_register(batch_uid: str):
    rows = _payslip_rows(db_session(), batch_uid)
    return jsonify(reports.register_document(batch_uid, rows)), 200


# -- release to the bank ---------------------------------------------------


def _submit_to_bank(instruction: dict[str, Any]) -> dict[str, Any]:
    """Posts the payment file to the external bank simulator.

    Separated from the view so the transport can be substituted in tests and so
    there is exactly one place where data leaves the company trust boundary.
    """
    base_url = str(current_app.config["BANK_SIM_URL"]).rstrip("/")
    timeout = int(current_app.config["UPSTREAM_TIMEOUT_SECONDS"])
    try:
        response = requests.post(
            f"{base_url}/v1/payments",
            json=instruction,
            timeout=timeout,
            headers={
                "X-Bank-Token": str(current_app.config["BANK_SIM_TOKEN"]),
                "Content-Type": "application/json",
            },
        )
    except requests.RequestException as exc:
        raise UpstreamError(
            "The bank could not be reached.", code="bank_unreachable"
        ) from exc

    try:
        payload = response.json()
    except ValueError as exc:
        raise UpstreamError(
            "The bank returned a malformed response.", code="bank_malformed_response"
        ) from exc
    if response.status_code >= 400:
        error = payload.get("error", {}) if isinstance(payload, dict) else {}
        raise UpstreamError(
            error.get("message", "The bank rejected the payment instruction."),
            code=error.get("code", "bank_rejected"),
        )
    return payload


def _instruction_payload(row: BankPaymentInstruction) -> dict[str, Any]:
    return {
        "batch_uid": row.batch_uid,
        "reference": row.bank_reference,
        "status": row.status,
        "currency": row.currency,
        "total_amount": f"{Decimal(row.total_amount):.2f}",
        "line_count": row.line_count,
        "value_date": row.value_date.isoformat() if row.value_date else None,
        "submitted_at": row.submitted_at.isoformat() if row.submitted_at else None,
        "released_at": row.released_at.isoformat() if row.released_at else None,
        "authorised_by": row.authorised_by,
        "message": row.bank_message,
    }


@bp.post("/batches/<batch_uid>/release")
def release_batch(batch_uid: str):
    session = db_session()
    body = request.get_json(silent=True) or {}
    authorised_by = _optional_text(body.get("authorised_by"), 80)

    existing = session.execute(
        select(BankPaymentInstruction).where(
            BankPaymentInstruction.batch_uid == batch_uid
        )
    ).scalar_one_or_none()
    if existing is not None:
        # Idempotent on batch_uid: a retried release returns the reference the
        # bank already issued rather than paying anyone twice.
        payload = _instruction_payload(existing)
        payload["already_released"] = True
        return jsonify(payload), 200

    rows = _payslip_rows(session, batch_uid)
    settled = _settled_decryption(session, batch_uid)
    if settled is None:
        raise ConflictError(
            "This batch has no accepted decryption to release.",
            code="batch_not_decrypted",
        )

    raw_value_date = body.get("value_date")
    try:
        value_date = (
            date.fromisoformat(str(raw_value_date))
            if raw_value_date
            else utcnow().date()
        )
    except ValueError as exc:
        raise ValidationError(
            "value_date must be an ISO date.", code="field_invalid"
        ) from exc

    instruction = reports.payment_instruction(
        batch_uid=batch_uid,
        rows=rows,
        currency=str(current_app.config["PAYMENT_CURRENCY"]),
        originator=str(current_app.config["ORGANISATION_NAME"]),
        value_date=value_date,
        authorised_by=authorised_by,
    )

    # The file must add up to the figure the HR Checker signed; if it does not,
    # something changed between decryption and release and no payment goes out.
    control_total = Decimal(settled.signed_control_total or 0).quantize(
        Decimal("0.01")
    )
    if Decimal(instruction["total_amount"]) != control_total:
        raise ConflictError(
            "The payment file does not add up to the signed control total.",
            code="control_total_mismatch",
        )

    if body.get("force_failure"):
        # Test hook forwarded verbatim so the failure path is exercised end to
        # end rather than simulated locally.
        instruction["force_failure"] = True

    answer = _submit_to_bank(instruction)
    reference = str(answer.get("reference") or "").strip()
    status = str(answer.get("status") or "").strip()
    if not reference or status not in {"successful", "failed"}:
        raise UpstreamError(
            "The bank did not return a usable payment reference.",
            code="bank_malformed_response",
        )

    received_at = answer.get("received_at")
    try:
        released_at = (
            datetime.fromisoformat(str(received_at)) if received_at else utcnow()
        )
    except ValueError:
        released_at = utcnow()

    row = BankPaymentInstruction(
        batch_uid=batch_uid,
        bank_reference=reference[:64],
        status=status,
        currency=instruction["currency"],
        total_amount=Decimal(instruction["total_amount"]),
        line_count=instruction["line_count"],
        value_date=value_date,
        payload_sha256=sha256_hex(canonical_bytes(instruction)),
        bank_message=_optional_text(answer.get("message"), 500),
        authorised_by=authorised_by,
        released_at=released_at,
    )
    session.add(row)
    session.commit()
    return jsonify(_instruction_payload(row)), 200


@bp.get("/batches/<batch_uid>/release")
def released_payment(batch_uid: str):
    row = db_session().execute(
        select(BankPaymentInstruction).where(
            BankPaymentInstruction.batch_uid == batch_uid
        )
    ).scalar_one_or_none()
    if row is None:
        raise NotFoundError(
            "This batch has not been released to the bank.", code="not_released"
        )
    return jsonify(_instruction_payload(row)), 200
