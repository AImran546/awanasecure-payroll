"""Payroll batch domain logic (FR6-FR11).

Everything here operates on ciphertext, hashes and signatures. No function in
this module ever holds a plaintext salary component: the only monetary value it
reads or writes is ``payroll_batch.signed_control_total``, which Table 4.9
explicitly authorises as a batch-level aggregate and which the HR Checker's
signature covers.

The three payroll-facing blueprints share this module rather than each growing
their own idea of "verify this batch", because a signature check that differs
between the HR view and the Finance view is not a check at all.
"""

from __future__ import annotations

import base64
import binascii
from datetime import datetime
from decimal import Decimal, InvalidOperation
from typing import Any, Sequence

from flask import current_app, request
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload, selectinload

from app import audit, clients, workflow
from app.models import (
    AppUser,
    AuditLog,
    BatchDocument,
    BatchSignature,
    BatchStatus,
    Employee,
    HeComputation,
    KeyStatus,
    KeyVersion,
    PaymentStatus,
    PayrollBatch,
    PayrollLine,
    RoleCode,
    SignatureStage,
    utcnow,
)
from awana_common.canonical import (
    batch_ciphertext_hash,
    canonical_bytes,
    money_str,
    sha256_hex,
)
from awana_common.errors import (
    ConflictError,
    NotFoundError,
    UpstreamError,
    ValidationError,
    WorkflowError,
)
from awana_common.signing import verify_payload

HR_ROLES: tuple[RoleCode, ...] = (
    RoleCode.HR_MAKER,
    RoleCode.HR_CHECKER,
    RoleCode.HR_MANAGER,
)
FINANCE_ROLES: tuple[RoleCode, ...] = (
    RoleCode.FINANCE_MAKER,
    RoleCode.FINANCE_CHECKER,
    RoleCode.FINANCE_APPROVER,
)
#: Roles allowed to read batch *metadata*. Reading metadata is not reading pay.
BATCH_VIEWER_ROLES: tuple[RoleCode, ...] = (
    *HR_ROLES,
    *FINANCE_ROLES,
    RoleCode.SYSTEM_ADMINISTRATOR,
)

#: Statuses for which the decryption service holds a released plaintext result.
REPORTABLE_STATUSES = frozenset({BatchStatus.DECRYPTED.value, BatchStatus.PAID.value})

_HEX_DIGITS = frozenset("0123456789abcdef")


# --------------------------------------------------------------------------
# Request parsing helpers
# --------------------------------------------------------------------------


def json_body() -> dict[str, Any]:
    body = request.get_json(silent=True)
    if body is None:
        return {}
    if not isinstance(body, dict):
        raise ValidationError("The request body must be a JSON object.")
    return body


def text_field(
    body: dict[str, Any],
    key: str,
    *,
    required: bool = True,
    max_length: int = 500,
) -> str | None:
    raw = body.get(key)
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        if required:
            raise ValidationError(f"'{key}' is required.", code="field_required")
        return None
    if not isinstance(raw, str):
        raise ValidationError(f"'{key}' must be text.", code="field_invalid")
    value = raw.strip()
    if len(value) > max_length:
        raise ValidationError(
            f"'{key}' must be at most {max_length} characters.", code="field_too_long"
        )
    return value


def int_field(
    body: dict[str, Any],
    key: str,
    *,
    required: bool = True,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int | None:
    raw = body.get(key)
    if raw is None:
        if required:
            raise ValidationError(f"'{key}' is required.", code="field_required")
        return None
    if isinstance(raw, bool) or not isinstance(raw, (int, str)):
        raise ValidationError(f"'{key}' must be a whole number.", code="field_invalid")
    try:
        value = int(raw)
    except (TypeError, ValueError) as exc:
        raise ValidationError(
            f"'{key}' must be a whole number.", code="field_invalid"
        ) from exc
    if minimum is not None and value < minimum:
        raise ValidationError(f"'{key}' must be at least {minimum}.", code="field_range")
    if maximum is not None and value > maximum:
        raise ValidationError(f"'{key}' must be at most {maximum}.", code="field_range")
    return value


def money_field(
    body: dict[str, Any], key: str, *, required: bool = True
) -> Decimal | None:
    """Money crosses the API boundary as a decimal string, never as a float."""
    raw = body.get(key)
    if raw is None or raw == "":
        if required:
            raise ValidationError(f"'{key}' is required.", code="field_required")
        return None
    if isinstance(raw, float):
        raise ValidationError(
            f"'{key}' must be a decimal string, not a floating point number.",
            code="money_must_be_string",
        )
    try:
        value = Decimal(str(raw)).quantize(Decimal("0.01"))
    except (InvalidOperation, ArithmeticError, ValueError) as exc:
        raise ValidationError(
            f"'{key}' is not a valid monetary amount.", code="field_invalid"
        ) from exc
    if not value.is_finite():
        raise ValidationError(
            f"'{key}' is not a valid monetary amount.", code="field_invalid"
        )
    if abs(value) >= Decimal("10000000000"):
        raise ValidationError(f"'{key}' is out of range.", code="field_range")
    return value


def decode_b64(value: Any, *, field: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise ValidationError(f"'{field}' must be base64 text.", code="field_invalid")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValidationError(
            f"'{field}' is not valid base64.", code="field_invalid"
        ) from exc


def b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def hex64(value: Any, *, field: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise ValidationError(
            f"'{field}' must be a 64-character SHA-256 hex digest.",
            code="field_invalid",
        )
    lowered = value.lower()
    if not set(lowered) <= _HEX_DIGITS:
        raise ValidationError(
            f"'{field}' must be a 64-character SHA-256 hex digest.",
            code="field_invalid",
        )
    return lowered


def query_int(name: str, *, minimum: int | None = None, maximum: int | None = None) -> int | None:
    raw = request.args.get(name)
    if raw is None or raw.strip() == "":
        return None
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValidationError(
            f"'{name}' must be a whole number.", code="field_invalid"
        ) from exc
    if minimum is not None and value < minimum:
        raise ValidationError(f"'{name}' must be at least {minimum}.", code="field_range")
    if maximum is not None and value > maximum:
        raise ValidationError(f"'{name}' must be at most {maximum}.", code="field_range")
    return value


def iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def money(value: Any) -> str | None:
    return money_str(value) if value is not None else None


# --------------------------------------------------------------------------
# Lookups
# --------------------------------------------------------------------------


def next_batch_uid(session: Session, year: int, month: int) -> str:
    """Returns the next free reference for a period, e.g. ``PR-2026-07-0001``.

    Derived from the highest existing reference rather than a row count so that
    a voided batch never has its number reused; the reference on a signed
    document must stay unique for the life of the system.
    """
    prefix = f"PR-{year:04d}-{month:02d}-"
    highest = session.execute(
        select(func.max(PayrollBatch.batch_uid)).where(
            PayrollBatch.batch_uid.like(f"{prefix}%")
        )
    ).scalar_one_or_none()

    sequence = 0
    if highest:
        tail = highest[len(prefix) :]
        if tail.isdigit():
            sequence = int(tail)
    return f"{prefix}{sequence + 1:04d}"


def load_batch(
    session: Session, batch_uid: str, *, with_lines: bool = False
) -> PayrollBatch:
    query = (
        select(PayrollBatch)
        .options(joinedload(PayrollBatch.key_version))
        .where(PayrollBatch.batch_uid == batch_uid)
    )
    if with_lines:
        query = query.options(
            selectinload(PayrollBatch.lines).joinedload(PayrollLine.employee)
        )
    batch = session.execute(query).unique().scalar_one_or_none()
    if batch is None:
        raise NotFoundError(
            f"No payroll batch with reference {batch_uid}.", code="batch_not_found"
        )
    return batch


def active_key_version(session: Session) -> KeyVersion:
    key_version = (
        session.execute(
            select(KeyVersion)
            .where(KeyVersion.status == KeyStatus.ACTIVE.value)
            .order_by(KeyVersion.created_at.desc())
        )
        .scalars()
        .first()
    )
    if key_version is not None:
        return key_version

    # Key *material* lives in the Finance Decryption Service; this database only
    # records metadata. If we have not seen the current version yet, ask that
    # service rather than failing, so a fresh deployment needs no manual
    # registration step. app.services.keys refuses anything that looks like
    # secret key material on the way in.
    from app.services import keys as key_service

    try:
        return key_service.sync_active_key_version(session)
    except Exception as exc:  # noqa: BLE001 - reported as a workflow conflict
        raise ConflictError(
            "No active CKKS key version is registered and the Finance Decryption "
            "Service did not publish one. Ask an administrator to rotate the key "
            "material before creating a payroll batch.",
            code="no_active_key_version",
        ) from exc


def ordered_lines(session: Session, batch: PayrollBatch) -> list[PayrollLine]:
    """Batch lines in the canonical (ascending employee id) hashing order."""
    return list(
        session.execute(
            select(PayrollLine)
            .options(joinedload(PayrollLine.employee))
            .where(PayrollLine.batch_id == batch.id)
            .order_by(PayrollLine.employee_id.asc())
        )
        .unique()
        .scalars()
    )


def signature_for(
    session: Session, batch: PayrollBatch, stage: SignatureStage | str
) -> BatchSignature | None:
    stage_value = stage.value if isinstance(stage, SignatureStage) else str(stage)
    return session.execute(
        select(BatchSignature)
        .options(joinedload(BatchSignature.signer).joinedload(AppUser.role))
        .where(
            BatchSignature.batch_id == batch.id,
            BatchSignature.stage == stage_value,
        )
    ).scalar_one_or_none()


def actor_directory(session: Session, user_ids: Sequence[int | None]) -> dict[int, dict[str, Any]]:
    wanted = {user_id for user_id in user_ids if user_id is not None}
    if not wanted:
        return {}
    users = (
        session.execute(
            select(AppUser).options(joinedload(AppUser.role)).where(AppUser.id.in_(wanted))
        )
        .unique()
        .scalars()
    )
    return {
        user.id: {
            "user_id": user.id,
            "username": user.username,
            "full_name": user.full_name,
            "role": user.role.code,
        }
        for user in users
    }


def submitted_employee_ids(session: Session, batch: PayrollBatch) -> list[int]:
    """The employee ids the HR Maker committed to at submit-for-check.

    The draft itself is never persisted -- it exists only in the maker's
    browser -- so the roster is recovered from the append-only audit entry
    written by ``batch.submit_for_check``. That journal cannot be edited or
    deleted, which makes it a stronger record of intent than a mutable column.
    """
    entry = (
        session.execute(
            select(AuditLog)
            .where(
                AuditLog.batch_id == batch.id,
                AuditLog.action == "batch.submit_for_check",
                AuditLog.outcome == "success",
            )
            .order_by(AuditLog.seq.desc())
            .limit(1)
        )
        .scalars()
        .first()
    )
    if entry is None:
        raise ValidationError(
            "This batch has no recorded submission, so the employee roster "
            "cannot be confirmed. The HR Maker must submit it for checking again.",
            code="missing_submission_record",
        )
    recorded = (entry.detail or {}).get("employee_ids")
    if not isinstance(recorded, list) or not recorded:
        raise ValidationError(
            "The recorded submission does not list an employee roster.",
            code="missing_submission_record",
        )
    return sorted(int(value) for value in recorded)


# --------------------------------------------------------------------------
# Canonical payload and signature verification
# --------------------------------------------------------------------------


def build_canonical_payload(
    batch: PayrollBatch,
    *,
    signer_user_id: int,
    stage: SignatureStage | str,
    nonce: str,
    employee_ids: Sequence[int],
    ciphertext_hash: str,
    signed_control_total: Any,
) -> dict[str, Any]:
    """The exact object of build-contract section 5, rebuilt from stored state.

    The client sends its own copy of this and it is compared field by field.
    The server never signs, but it does decide what a signature is allowed to
    mean, so the payload is reconstructed here rather than trusted.
    """
    stage_value = stage.value if isinstance(stage, SignatureStage) else str(stage)
    return {
        "batch_uid": batch.batch_uid,
        "ciphertext_hash": ciphertext_hash,
        "employee_ids": sorted(int(value) for value in employee_ids),
        "key_version_uid": batch.key_version.key_version_uid,
        "line_count": len(employee_ids),
        "maker_user_id": batch.maker_user_id,
        "nonce": nonce,
        "packing_version": batch.packing_version,
        "period_month": int(batch.period_month),
        "period_year": int(batch.period_year),
        "signed_control_total": money_str(signed_control_total),
        "signer_user_id": int(signer_user_id),
        "stage": stage_value,
    }


def verify_batch_signature(
    session: Session,
    batch: PayrollBatch,
    stage: SignatureStage | str,
    *,
    strict: bool = True,
) -> dict[str, Any]:
    """Re-derives the evidence and re-checks the signature over it.

    Three independent things are asserted: the ciphertext still hashes to what
    was signed, the canonical payload still describes the batch as stored, and
    the signature still verifies under the signer's public key. A batch that
    fails any of them is refused rather than reported, because the next step
    after a Finance review is moving real money.
    """
    stage_value = stage.value if isinstance(stage, SignatureStage) else str(stage)
    checked_at = utcnow()
    signature = signature_for(session, batch, stage_value)

    if signature is None:
        result = {
            "stage": stage_value,
            "hash_matches": False,
            "signature_valid": False,
            "signer": None,
            "verified_at": None,
            "checked_at": iso(checked_at),
            "reason": "no_signature_recorded",
        }
        if strict:
            raise ValidationError(
                f"This batch carries no {stage_value} signature.",
                code="signature_missing",
                details=result,
            )
        return result

    lines = ordered_lines(session, batch)
    recomputed_hash = (
        batch_ciphertext_hash([(line.employee_id, line.packed_components_ct) for line in lines])
        if lines
        else None
    )
    signed_hash = (signature.canonical_payload or {}).get("ciphertext_hash")
    hash_matches = bool(
        recomputed_hash is not None
        and recomputed_hash == signed_hash
        and recomputed_hash == batch.ciphertext_hash
    )

    rebuilt = build_canonical_payload(
        batch,
        signer_user_id=signature.signer_user_id,
        stage=stage_value,
        nonce=str((signature.canonical_payload or {}).get("nonce", "")),
        employee_ids=[line.employee_id for line in lines],
        ciphertext_hash=recomputed_hash or "",
        signed_control_total=batch.signed_control_total
        if batch.signed_control_total is not None
        else Decimal("0.00"),
    )
    payload_matches = rebuilt == (signature.canonical_payload or {})

    signature_valid = bool(
        payload_matches
        and verify_payload(
            signature.signer_public_key,
            canonical_bytes(signature.canonical_payload),
            signature.signature_value,
        )
    )

    signer = signature.signer
    result = {
        "stage": stage_value,
        "hash_matches": hash_matches,
        "signature_valid": signature_valid,
        "signer": {
            "user_id": signature.signer_user_id,
            "username": signer.username if signer else None,
            "full_name": signer.full_name if signer else None,
            "role": signature.signer_role,
        },
        "algorithm": signature.algorithm,
        "payload_sha256": signature.payload_sha256,
        "verified_at": iso(signature.verified_at),
        "checked_at": iso(checked_at),
        "payload_matches": payload_matches,
    }

    if strict and not (hash_matches and signature_valid):
        if not hash_matches:
            reason = (
                "The stored ciphertext no longer hashes to the value that was "
                "signed. This batch has been altered since approval."
            )
            code = "ciphertext_hash_mismatch"
        elif not payload_matches:
            reason = (
                "The signed statement no longer describes this batch. This batch "
                "has been altered since approval."
            )
            code = "canonical_payload_mismatch"
        else:
            reason = "The approval signature on this batch did not verify."
            code = "signature_invalid"
        result["reason"] = code
        raise ValidationError(reason, code=code, details=result)

    return result


# --------------------------------------------------------------------------
# Homomorphic computation (FR7)
# --------------------------------------------------------------------------


def _ms(value: Any) -> Decimal:
    try:
        return Decimal(str(round(float(value or 0), 3)))
    except (TypeError, ValueError, InvalidOperation):
        return Decimal("0")


def run_homomorphic_computation(session: Session, batch: PayrollBatch) -> dict[str, Any]:
    """Hands every line ciphertext to the HE engine and stores what comes back.

    The engine holds public and evaluation keys only. Nothing decrypted crosses
    this call in either direction; what returns is encrypted net pay per line
    and one encrypted batch aggregate.
    """
    lines = ordered_lines(session, batch)
    if not lines:
        raise ValidationError(
            "This batch has no encrypted lines to compute on.", code="empty_batch"
        )

    key_version_uid = batch.key_version.key_version_uid
    request_lines = [
        {"line_ref": str(line.employee_id), "ciphertext_b64": b64(line.packed_components_ct)}
        for line in lines
    ]
    bytes_in = sum(line.packed_components_bytes for line in lines)

    response = clients.he_engine().compute_batch(
        batch_uid=batch.batch_uid,
        key_version_uid=key_version_uid,
        lines=request_lines,
    )

    returned_uid = response.get("key_version_uid")
    if returned_uid and returned_uid != key_version_uid:
        raise UpstreamError(
            "The processing engine answered under a different key version than "
            "the one this batch is bound to.",
            code="key_version_mismatch",
        )

    by_ref: dict[str, dict[str, Any]] = {}
    for item in response.get("lines") or []:
        if isinstance(item, dict) and item.get("line_ref") is not None:
            by_ref[str(item["line_ref"])] = item

    evaluate_ms = Decimal("0")
    bytes_out = 0
    for line in lines:
        item = by_ref.get(str(line.employee_id))
        if item is None:
            raise UpstreamError(
                "The processing engine did not return a result for every line.",
                code="incomplete_computation",
            )
        ciphertext = decode_b64(item.get("net_pay_ct_b64"), field="net_pay_ct_b64")
        line.net_pay_ct = ciphertext
        line.net_pay_sha256 = sha256_hex(ciphertext)
        line.net_pay_bytes = len(ciphertext)
        evaluate_ms += _ms(item.get("duration_ms"))
        bytes_out += len(ciphertext)

    aggregate = response.get("aggregate")
    if not isinstance(aggregate, dict):
        raise UpstreamError(
            "The processing engine did not return an encrypted batch aggregate.",
            code="missing_aggregate",
        )
    aggregate_ct = decode_b64(aggregate.get("ciphertext_b64"), field="aggregate.ciphertext_b64")
    batch.aggregate_total_ct = aggregate_ct
    batch.aggregate_total_sha256 = sha256_hex(aggregate_ct)
    bytes_out += len(aggregate_ct)

    aggregate_ms = _ms(aggregate.get("duration_ms"))
    total_ms = _ms(response.get("total_duration_ms")) or (evaluate_ms + aggregate_ms)
    engine = str(response.get("engine") or "unknown")[:80]
    operations = response.get("operations")
    if not isinstance(operations, dict):
        operations = {}

    session.add(
        HeComputation(
            batch_id=batch.id,
            key_version_id=batch.key_version_id,
            engine=engine,
            line_count=len(lines),
            evaluate_ms=evaluate_ms,
            aggregate_ms=aggregate_ms,
            total_ms=total_ms,
            ciphertext_bytes_in=bytes_in,
            ciphertext_bytes_out=bytes_out,
            operations=operations,
        )
    )
    session.flush()

    return {
        "engine": engine,
        "key_version_uid": key_version_uid,
        "line_count": len(lines),
        "evaluate_ms": float(evaluate_ms),
        "aggregate_ms": float(aggregate_ms),
        "total_ms": float(total_ms),
        "ciphertext_bytes_in": bytes_in,
        "ciphertext_bytes_out": bytes_out,
        "operations": operations,
        "aggregate_total_sha256": batch.aggregate_total_sha256,
    }


def he_computations(session: Session, batch: PayrollBatch) -> list[dict[str, Any]]:
    rows = (
        session.execute(
            select(HeComputation)
            .where(HeComputation.batch_id == batch.id)
            .order_by(HeComputation.created_at.asc())
        )
        .scalars()
        .all()
    )
    return [
        {
            "engine": row.engine,
            "line_count": row.line_count,
            "evaluate_ms": float(row.evaluate_ms),
            "aggregate_ms": float(row.aggregate_ms),
            "total_ms": float(row.total_ms),
            "ciphertext_bytes_in": int(row.ciphertext_bytes_in),
            "ciphertext_bytes_out": int(row.ciphertext_bytes_out),
            "operations": row.operations or {},
            "created_at": iso(row.created_at),
        }
        for row in rows
    ]


# --------------------------------------------------------------------------
# Evidence bundle for the decryption boundary (contract section 8)
# --------------------------------------------------------------------------


def build_decryption_evidence(session: Session, batch: PayrollBatch) -> dict[str, Any]:
    """Everything the Finance Decryption Service needs to check us.

    The bundle is deliberately self-contained: the service recomputes the
    ciphertext hash, verifies the HR signature against the public key carried
    here, confirms the key version and only then touches its secret key. It is
    not asked to trust that this API already did those things.
    """
    signature = signature_for(session, batch, SignatureStage.HR_VERIFICATION)
    if signature is None:
        raise ValidationError(
            "This batch carries no HR verification signature and cannot be decrypted.",
            code="signature_missing",
        )
    if batch.aggregate_total_ct is None:
        raise ValidationError(
            "This batch has no encrypted aggregate to reconcile against.",
            code="missing_aggregate",
        )

    lines = ordered_lines(session, batch)
    actors = actor_directory(
        session,
        [
            batch.maker_user_id,
            batch.checker_user_id,
            batch.finance_maker_user_id,
            batch.finance_checker_user_id,
            batch.finance_approver_user_id,
        ],
    )

    payload = signature.canonical_payload or {}

    # Flat, because the decryption service parses this bundle strictly and its
    # shape is the published contract for that service, not ours.
    return {
        "batch_uid": batch.batch_uid,
        "period_year": int(batch.period_year),
        "period_month": int(batch.period_month),
        "status": batch.status,
        "packing_version": batch.packing_version,
        "key_version_uid": batch.key_version.key_version_uid,
        "context_fingerprint": batch.key_version.context_fingerprint,
        "public_key_fingerprint": batch.key_version.public_key_fingerprint,
        "employee_count": batch.employee_count,
        "line_count": len(lines),
        "ciphertext_hash": batch.ciphertext_hash,
        "signed_control_total": money(batch.signed_control_total),
        "aggregate_ciphertext_b64": b64(batch.aggregate_total_ct),
        "aggregate_sha256": batch.aggregate_total_sha256,
        "signature": {
            "stage": signature.stage,
            "algorithm": signature.algorithm,
            "signer_user_id": signature.signer_user_id,
            "signer_role": signature.signer_role,
            "signer_username": signature.signer.username if signature.signer else None,
            "signer_full_name": signature.signer.full_name if signature.signer else None,
            "signer_public_key_b64": b64(signature.signer_public_key),
            # The decryption service rebuilds the signed payload from first
            # principles and needs the two fields it cannot derive from the
            # ciphertext: who prepared the batch, and the step-up nonce that
            # bound the signature to one authorisation.
            "maker_user_id": payload.get("maker_user_id", batch.maker_user_id),
            "nonce": payload.get("nonce", ""),
            "canonical_payload": signature.canonical_payload,
            "payload_sha256": signature.payload_sha256,
            "signature_b64": b64(signature.signature_value),
            "signed_at": iso(batch.signed_at),
        },
        "lines": [
            {
                "employee_id": line.employee_id,
                "employee_no": line.employee.employee_no,
                "employee_name": line.employee.name,
                "department": line.employee.department,
                "position": line.employee.position,
                "line_index": line.line_index,
                "bank_name": line.employee.bank_name,
                "bank_account_last4": line.employee.bank_account_last4,
                "ciphertext_b64": b64(line.packed_components_ct),
                "packed_components_sha256": line.packed_components_sha256,
                "net_pay_ct_b64": b64(line.net_pay_ct) if line.net_pay_ct else None,
                "net_pay_sha256": line.net_pay_sha256,
            }
            for line in lines
        ],
        "authorisation": {
            "hr_maker": actors.get(batch.maker_user_id),
            "hr_checker": actors.get(batch.checker_user_id),
            "finance_maker": actors.get(batch.finance_maker_user_id),
            "finance_checker": actors.get(batch.finance_checker_user_id),
            "finance_approver": actors.get(batch.finance_approver_user_id),
            "signed_at": iso(batch.signed_at),
            "computed_at": iso(batch.computed_at),
            "finance_maker_at": iso(batch.finance_maker_at),
            "finance_checker_at": iso(batch.finance_checker_at),
            "approved_at": iso(batch.approved_at),
        },
    }


# --------------------------------------------------------------------------
# Presentation
# --------------------------------------------------------------------------


def batch_documents(session: Session, batch: PayrollBatch) -> list[dict[str, Any]]:
    rows = (
        session.execute(
            select(BatchDocument)
            .where(BatchDocument.batch_id == batch.id)
            .order_by(BatchDocument.uploaded_at.desc())
        )
        .scalars()
        .all()
    )
    uploaders = actor_directory(session, [row.uploaded_by_user_id for row in rows])
    return [
        {
            "id": row.id,
            "document_type": row.document_type,
            "filename": row.filename,
            "content_sha256": row.content_sha256,
            "size_bytes": row.size_bytes,
            "note": row.note,
            "uploaded_by": uploaders.get(row.uploaded_by_user_id),
            "uploaded_at": iso(row.uploaded_at),
        }
        for row in rows
    ]


def batch_brief(batch: PayrollBatch) -> dict[str, Any]:
    """The list-view shape. Metadata only -- no ciphertext, no per-employee row."""
    return {
        "batch_uid": batch.batch_uid,
        "period_year": int(batch.period_year),
        "period_month": int(batch.period_month),
        "status": batch.status,
        "employee_count": batch.employee_count,
        "budget_amount": money(batch.budget_amount),
        "signed_control_total": money(batch.signed_control_total),
        "ciphertext_hash": batch.ciphertext_hash,
        "packing_version": batch.packing_version,
        "key_version_uid": batch.key_version.key_version_uid,
        "created_at": iso(batch.created_at),
        "updated_at": iso(batch.updated_at),
        "is_voided": batch.voided_at is not None,
        "is_superseded": batch.superseded_by_batch_id is not None,
    }


def batch_summary(
    session: Session, batch: PayrollBatch, *, audience: str
) -> dict[str, Any]:
    """Metadata view of one batch.

    ``audience='finance'`` omits everything that identifies an individual line.
    Table 4.1 grants Finance Maker and Finance Checker "aggregate and metadata
    only"; a per-employee row -- even a ciphertext digest -- is outside that
    grant, so it is not assembled at all rather than filtered late.
    """
    if audience not in {"hr", "finance"}:
        raise ValueError(f"unknown audience {audience!r}")

    actors = actor_directory(
        session,
        [
            batch.maker_user_id,
            batch.checker_user_id,
            batch.finance_maker_user_id,
            batch.finance_checker_user_id,
            batch.finance_approver_user_id,
            batch.rejected_by_user_id,
        ],
    )

    summary: dict[str, Any] = {
        **batch_brief(batch),
        "aggregate_total_sha256": batch.aggregate_total_sha256,
        "has_encrypted_aggregate": batch.aggregate_total_ct is not None,
        "key_version": {
            "key_version_uid": batch.key_version.key_version_uid,
            "status": batch.key_version.status,
            "packing_version": batch.key_version.packing_version,
            "context_fingerprint": batch.key_version.context_fingerprint,
            "public_key_fingerprint": batch.key_version.public_key_fingerprint,
        },
        "actors": {
            "hr_maker": actors.get(batch.maker_user_id),
            "hr_checker": actors.get(batch.checker_user_id),
            "finance_maker": actors.get(batch.finance_maker_user_id),
            "finance_checker": actors.get(batch.finance_checker_user_id),
            "finance_approver": actors.get(batch.finance_approver_user_id),
            "rejected_by": actors.get(batch.rejected_by_user_id),
        },
        "timestamps": {
            "created_at": iso(batch.created_at),
            "submitted_at": iso(batch.submitted_at),
            "signed_at": iso(batch.signed_at),
            "computed_at": iso(batch.computed_at),
            "finance_maker_at": iso(batch.finance_maker_at),
            "finance_checker_at": iso(batch.finance_checker_at),
            "approved_at": iso(batch.approved_at),
            "decrypted_at": iso(batch.decrypted_at),
            "paid_at": iso(batch.paid_at),
            "rejected_at": iso(batch.rejected_at),
            "voided_at": iso(batch.voided_at),
        },
        "void_reason": batch.void_reason,
        "rejection_reason": batch.rejection_reason,
        "supersedes_batch_uid": _linked_uid(session, batch.supersedes_batch_id),
        "superseded_by_batch_uid": _linked_uid(session, batch.superseded_by_batch_id),
        "documents": batch_documents(session, batch),
        "signatures": [
            {
                "stage": row.stage,
                "algorithm": row.algorithm,
                "signer_user_id": row.signer_user_id,
                "signer_role": row.signer_role,
                "payload_sha256": row.payload_sha256,
                "verified_at": iso(row.verified_at),
            }
            for row in session.execute(
                select(BatchSignature)
                .where(BatchSignature.batch_id == batch.id)
                .order_by(BatchSignature.created_at.asc())
            )
            .scalars()
            .all()
        ],
    }

    if audience == "hr":
        lines = ordered_lines(session, batch)
        summary["computation"] = he_computations(session, batch)
        summary["lines"] = [
            {
                "employee_id": line.employee_id,
                "employee_no": line.employee.employee_no,
                "employee_name": line.employee.name,
                "line_index": line.line_index,
                "packed_components_sha256": line.packed_components_sha256,
                "packed_components_bytes": line.packed_components_bytes,
                "net_pay_sha256": line.net_pay_sha256,
                "net_pay_bytes": line.net_pay_bytes,
            }
            for line in lines
        ]
    else:
        summary["computation"] = [
            {key: value for key, value in row.items() if key != "operations"}
            for row in he_computations(session, batch)
        ]

    return summary


def _linked_uid(session: Session, batch_id: int | None) -> str | None:
    if batch_id is None:
        return None
    return session.execute(
        select(PayrollBatch.batch_uid).where(PayrollBatch.id == batch_id)
    ).scalar_one_or_none()


def payment_rows(session: Session, batch_id: int | None = None) -> list[dict[str, Any]]:
    query = (
        select(PaymentStatus, PayrollBatch.batch_uid)
        .join(PayrollBatch, PayrollBatch.id == PaymentStatus.batch_id)
        .order_by(PaymentStatus.submitted_at.desc())
    )
    if batch_id is not None:
        query = query.where(PaymentStatus.batch_id == batch_id)
    rows = session.execute(query).all()
    actors = actor_directory(session, [row[0].released_by_user_id for row in rows])
    return [
        {
            "id": payment.id,
            "batch_uid": batch_uid,
            "aggregate_amount": money(payment.aggregate_amount),
            "payment_reference": payment.payment_reference,
            "status": payment.status,
            "bank_message": payment.bank_message,
            "released_by": actors.get(payment.released_by_user_id),
            "submitted_at": iso(payment.submitted_at),
            "settled_at": iso(payment.settled_at),
        }
        for payment, batch_uid in rows
    ]


# --------------------------------------------------------------------------
# Guards used by more than one blueprint
# --------------------------------------------------------------------------


def assert_status(batch: PayrollBatch, *expected: BatchStatus | str) -> None:
    wanted = {item.value if isinstance(item, BatchStatus) else str(item) for item in expected}
    if batch.status not in wanted:
        raise WorkflowError(
            f"This batch is '{batch.status}'; that action needs it to be "
            + " or ".join(f"'{value}'" for value in sorted(wanted))
            + ".",
            code="unexpected_status",
            details={"status": batch.status, "expected": sorted(wanted)},
        )


def assert_not_superseded(batch: PayrollBatch) -> None:
    if batch.superseded_by_batch_id is not None:
        raise ConflictError(
            "This batch has already been replaced by a later one.",
            code="batch_superseded",
        )


def max_batch_lines() -> int:
    return int(current_app.config.get("MAX_BATCH_LINES", 500))


def record_transition(
    session: Session,
    batch: PayrollBatch,
    transition: workflow.Transition,
    *,
    detail: dict[str, Any] | None = None,
) -> None:
    audit.record(
        session,
        action=transition.action,
        entity_type="payroll_batch",
        entity_id=batch.batch_uid,
        batch_id=batch.id,
        detail={
            "from": transition.source.value,
            "to": transition.target.value,
            **(detail or {}),
        },
    )


def load_employees(session: Session, employee_ids: Sequence[int]) -> dict[int, Employee]:
    if not employee_ids:
        return {}
    employees = (
        session.execute(select(Employee).where(Employee.id.in_(set(employee_ids))))
        .scalars()
        .all()
    )
    return {employee.id: employee for employee in employees}
