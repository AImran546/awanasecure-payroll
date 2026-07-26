"""Finance review, authorisation and release endpoints (FR9, FR10).

Finance approves a payroll run without ever seeing one. Table 4.1 grants the
Finance Maker and Finance Checker "aggregate and metadata only", and the
Finance Approver "authorised output only" -- output that is produced inside the
Finance Decryption Service, never here. Every view in this module is therefore
built from batch-level fields explicitly, rather than by filtering a richer
object late, so a future edit cannot leak a per-employee row by omission.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from flask import Blueprint, jsonify
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit, clients, workflow
from app.clients import UpstreamRejected
from app.extensions import db_session
from app.models import (
    AppUser,
    BatchDocument,
    BatchSignature,
    BatchStatus,
    PaymentState,
    PaymentStatus,
    PayrollBatch,
    RoleCode,
    SignatureStage,
    utcnow,
)
from app.security import current_user, require_roles
from app.services import batch_service as svc
from awana_common.canonical import canonical_bytes, sha256_hex
from awana_common.errors import ConflictError, UpstreamError, ValidationError
from awana_common.signing import SIGNATURE_ALGORITHM, verify_payload

bp = Blueprint("finance", __name__, url_prefix="/api/v1/finance")

#: Which status each Finance role is waiting on.
_QUEUE_FOR_ROLE: dict[str, tuple[str, ...]] = {
    RoleCode.FINANCE_MAKER.value: (BatchStatus.PENDING_FINANCE_MAKER.value,),
    RoleCode.FINANCE_CHECKER.value: (BatchStatus.PENDING_FINANCE_CHECKER.value,),
    RoleCode.FINANCE_APPROVER.value: (
        BatchStatus.PENDING_FINANCE_APPROVER.value,
        BatchStatus.APPROVED_FOR_RELEASE.value,
        BatchStatus.DECRYPTED.value,
    ),
}

#: The Finance approval statement.
#:
#: Deliberately *not* the section 5 payload: that one commits to
#: ``employee_ids``, and a Finance signer must not hold the roster in order to
#: sign. Finance attests to the aggregate and to the digest of the ciphertext it
#: is approving, which is exactly the evidence it was shown.
_FINANCE_CANONICAL_FIELDS = (
    "batch_uid",
    "ciphertext_hash",
    "decision",
    "key_version_uid",
    "line_count",
    "nonce",
    "period_month",
    "period_year",
    "signed_control_total",
    "signer_user_id",
    "stage",
)

_SUCCESSFUL_BANK_STATES = frozenset({"successful", "success", "settled", "completed"})
_FAILED_BANK_STATES = frozenset({"failed", "failure", "error"})
_REJECTED_BANK_STATES = frozenset({"rejected", "declined", "refused"})


# --------------------------------------------------------------------------
# Finance approval signatures
# --------------------------------------------------------------------------


def _finance_payload(
    batch: PayrollBatch,
    *,
    signer_user_id: int,
    stage: SignatureStage,
    decision: str,
    nonce: str,
) -> dict[str, Any]:
    return {
        "batch_uid": batch.batch_uid,
        "ciphertext_hash": batch.ciphertext_hash,
        "decision": decision,
        "key_version_uid": batch.key_version.key_version_uid,
        "line_count": int(batch.employee_count),
        "nonce": nonce,
        "period_month": int(batch.period_month),
        "period_year": int(batch.period_year),
        "signed_control_total": svc.money(batch.signed_control_total),
        "signer_user_id": int(signer_user_id),
        "stage": stage.value,
    }


def _record_finance_signature(
    session: Session,
    batch: PayrollBatch,
    user: AppUser,
    *,
    stage: SignatureStage,
    decision: str,
    nonce: str,
    body: dict[str, Any],
) -> str | None:
    """Persists a Finance approval signature when one is offered.

    A signature is optional at the Finance stages -- the segregation-of-duties
    guard and the audit chain already bind the decision to a person -- but when
    one is supplied it is verified against the server's own statement, never
    against the client's.
    """
    signature_b64 = svc.text_field(body, "signature_b64", required=False, max_length=200)
    if signature_b64 is None:
        return None

    if user.signing_public_key is None:
        raise ValidationError(
            "You have no approval key registered, so a signature cannot be "
            "accepted for this decision.",
            code="no_signing_key",
        )

    rebuilt = _finance_payload(
        batch,
        signer_user_id=user.id,
        stage=stage,
        decision=decision,
        nonce=nonce,
    )
    submitted = body.get("canonical_payload")
    if not isinstance(submitted, dict):
        raise ValidationError(
            "'canonical_payload' must accompany 'signature_b64'.",
            code="field_required",
        )
    mismatched = [
        field
        for field in _FINANCE_CANONICAL_FIELDS
        if submitted.get(field) != rebuilt[field]
    ]
    if mismatched or set(submitted) - set(_FINANCE_CANONICAL_FIELDS):
        raise ValidationError(
            "The signed statement does not match this batch as the server "
            "recorded it. Nothing has been signed.",
            code="canonical_payload_mismatch",
            details={"mismatched_fields": sorted(set(mismatched))},
        )

    signature_value = svc.decode_b64(signature_b64, field="signature_b64")
    payload_bytes = canonical_bytes(rebuilt)
    if not verify_payload(user.signing_public_key, payload_bytes, signature_value):
        raise ValidationError(
            "The approval signature did not verify against your enrolled key.",
            code="signature_invalid",
        )

    payload_sha256 = sha256_hex(payload_bytes)
    session.add(
        BatchSignature(
            batch_id=batch.id,
            signer_user_id=user.id,
            signer_role=user.role.code,
            stage=stage.value,
            algorithm=user.signing_algorithm or SIGNATURE_ALGORITHM,
            canonical_payload=rebuilt,
            payload_sha256=payload_sha256,
            signature_value=signature_value,
            signer_public_key=user.signing_public_key,
        )
    )
    session.flush()
    return payload_sha256


def _decision_from(body: dict[str, Any], *, default: str = "approve") -> str:
    decision = svc.text_field(body, "decision", required=False, max_length=20) or default
    decision = decision.lower()
    if decision not in {"approve", "reject"}:
        raise ValidationError(
            "'decision' must be 'approve' or 'reject'.", code="field_invalid"
        )
    return decision


def _comment_from(body: dict[str, Any], *, decision: str) -> str | None:
    comment = svc.text_field(
        body, "comment", required=(decision == "reject"), max_length=2000
    )
    if decision == "reject" and not comment:
        raise ValidationError(
            "A reason is required when rejecting a payroll batch.",
            code="field_required",
        )
    return comment


# --------------------------------------------------------------------------
# Queue and review
# --------------------------------------------------------------------------


@bp.get("/queue")
@require_roles(*svc.FINANCE_ROLES)
def queue():
    session = db_session()
    user = current_user()
    statuses = _QUEUE_FOR_ROLE.get(user.role.code, ())

    batches = (
        session.execute(
            select(PayrollBatch)
            .where(PayrollBatch.status.in_(statuses))
            .order_by(
                PayrollBatch.period_year.asc(),
                PayrollBatch.period_month.asc(),
                PayrollBatch.id.asc(),
            )
        )
        .unique()
        .scalars()
        .all()
    )
    return jsonify(
        {
            "role": user.role.code,
            "awaiting_statuses": list(statuses),
            "batches": [svc.batch_brief(batch) for batch in batches],
        }
    )


@bp.get("/batches/<batch_uid>/review")
@require_roles(
    RoleCode.FINANCE_MAKER, RoleCode.FINANCE_CHECKER, RoleCode.FINANCE_APPROVER
)
def review(batch_uid: str):
    """The Finance review pack: aggregate, provenance and nothing else.

    The signature is re-verified on every call rather than cached. A stored
    "verified" flag would only tell Finance that the batch was intact at some
    point in the past, which is not the question they are being asked.
    """
    session = db_session()
    batch = svc.load_batch(session, batch_uid)
    verification = svc.verify_batch_signature(
        session, batch, SignatureStage.HR_VERIFICATION
    )
    actors = svc.actor_directory(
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

    return jsonify(
        {
            "batch_uid": batch.batch_uid,
            "period": {
                "year": int(batch.period_year),
                "month": int(batch.period_month),
            },
            "status": batch.status,
            "employee_count": batch.employee_count,
            "budget_amount": svc.money(batch.budget_amount),
            "signed_control_total": svc.money(batch.signed_control_total),
            "ciphertext_hash": batch.ciphertext_hash,
            "aggregate_total_sha256": batch.aggregate_total_sha256,
            "key_version_uid": batch.key_version.key_version_uid,
            "packing_version": batch.packing_version,
            "signature_verification": verification,
            "documents": svc.batch_documents(session, batch),
            "approvals": {
                "hr_maker": actors.get(batch.maker_user_id),
                "hr_checker": actors.get(batch.checker_user_id),
                "finance_maker": actors.get(batch.finance_maker_user_id),
                "finance_checker": actors.get(batch.finance_checker_user_id),
                "finance_approver": actors.get(batch.finance_approver_user_id),
                "rejected_by": actors.get(batch.rejected_by_user_id),
            },
            "timestamps": {
                "submitted_at": svc.iso(batch.submitted_at),
                "signed_at": svc.iso(batch.signed_at),
                "computed_at": svc.iso(batch.computed_at),
                "finance_maker_at": svc.iso(batch.finance_maker_at),
                "finance_checker_at": svc.iso(batch.finance_checker_at),
                "approved_at": svc.iso(batch.approved_at),
                "decrypted_at": svc.iso(batch.decrypted_at),
                "paid_at": svc.iso(batch.paid_at),
                "rejected_at": svc.iso(batch.rejected_at),
            },
            "rejection_reason": batch.rejection_reason,
            "void_reason": batch.void_reason,
        }
    )


# --------------------------------------------------------------------------
# Maker / checker / approver decisions
# --------------------------------------------------------------------------


def _apply_finance_decision(
    session: Session,
    batch: PayrollBatch,
    user: AppUser,
    *,
    stage: SignatureStage,
    approve_target: BatchStatus,
    reject_target: BatchStatus,
    body: dict[str, Any],
    step_up_nonce: str | None = None,
) -> tuple[str, str | None]:
    decision = _decision_from(body)
    comment = _comment_from(body, decision=decision)

    svc.verify_batch_signature(session, batch, SignatureStage.HR_VERIFICATION)

    payload_sha256 = _record_finance_signature(
        session,
        batch,
        user,
        stage=stage,
        decision=decision,
        nonce=step_up_nonce or "",
        body=body,
    )

    if decision == "reject":
        batch.rejection_reason = comment
        transition = workflow.apply_transition(
            session, batch, target=reject_target, actor=user
        )
    else:
        transition = workflow.apply_transition(
            session,
            batch,
            target=approve_target,
            actor=user,
            step_up_nonce=step_up_nonce,
        )

    svc.record_transition(
        session,
        batch,
        transition,
        detail={
            "decision": decision,
            "comment": comment,
            "stage": stage.value,
            "payload_sha256": payload_sha256,
            "signed": payload_sha256 is not None,
        },
    )
    return decision, comment


@bp.post("/batches/<batch_uid>/maker-review")
@require_roles(RoleCode.FINANCE_MAKER)
def maker_review(batch_uid: str):
    session = db_session()
    user = current_user()
    batch = svc.load_batch(session, batch_uid)
    svc.assert_status(batch, BatchStatus.PENDING_FINANCE_MAKER)
    svc.assert_not_superseded(batch)

    decision, _ = _apply_finance_decision(
        session,
        batch,
        user,
        stage=SignatureStage.FINANCE_MAKER_REVIEW,
        approve_target=BatchStatus.PENDING_FINANCE_CHECKER,
        reject_target=BatchStatus.REJECTED,
        body=svc.json_body(),
    )
    return jsonify(
        {"decision": decision, "batch": svc.batch_summary(session, batch, audience="finance")}
    )


@bp.post("/batches/<batch_uid>/checker-approve")
@require_roles(RoleCode.FINANCE_CHECKER)
def checker_approve(batch_uid: str):
    session = db_session()
    user = current_user()
    batch = svc.load_batch(session, batch_uid)
    svc.assert_status(batch, BatchStatus.PENDING_FINANCE_CHECKER)
    svc.assert_not_superseded(batch)

    # The maker/checker separation is enforced by the workflow guard on this
    # transition, not by this view; the rule lives in one place.
    decision, _ = _apply_finance_decision(
        session,
        batch,
        user,
        stage=SignatureStage.FINANCE_CHECKER_APPROVAL,
        approve_target=BatchStatus.PENDING_FINANCE_APPROVER,
        reject_target=BatchStatus.REJECTED,
        body=svc.json_body(),
    )
    return jsonify(
        {"decision": decision, "batch": svc.batch_summary(session, batch, audience="finance")}
    )


@bp.post("/batches/<batch_uid>/approver-authorise")
@require_roles(RoleCode.FINANCE_APPROVER)
def approver_authorise(batch_uid: str):
    session = db_session()
    user = current_user()
    batch = svc.load_batch(session, batch_uid)
    svc.assert_status(batch, BatchStatus.PENDING_FINANCE_APPROVER)
    svc.assert_not_superseded(batch)

    body = svc.json_body()
    decision = _decision_from(body)
    # Step-up is what makes authorisation a deliberate act; a rejection stops
    # the run and needs no such proof.
    nonce = (
        svc.text_field(body, "step_up_nonce", max_length=128)
        if decision == "approve"
        else None
    )

    decision, _ = _apply_finance_decision(
        session,
        batch,
        user,
        stage=SignatureStage.FINANCE_APPROVER_AUTHORISATION,
        approve_target=BatchStatus.APPROVED_FOR_RELEASE,
        reject_target=BatchStatus.REJECTED,
        body=body,
        step_up_nonce=nonce,
    )
    return jsonify(
        {"decision": decision, "batch": svc.batch_summary(session, batch, audience="finance")}
    )


# --------------------------------------------------------------------------
# Decrypt inside the Finance boundary (FR10)
# --------------------------------------------------------------------------


def _reject_for_reconciliation(
    session: Session, batch: PayrollBatch, user: AppUser, reason: str
) -> None:
    """Rejects the batch and commits, because the caller is about to 422.

    The rejection is the important part of this outcome: a batch whose
    decrypted aggregate disagrees with the signed control total must not stay
    approved for release just because the response is an error.
    """
    batch.rejection_reason = reason
    transition = workflow.apply_transition(
        session, batch, target=BatchStatus.REJECTED, actor=user
    )
    svc.record_transition(
        session,
        batch,
        transition,
        detail={"reason": reason[:300], "cause": "reconciliation_failed"},
    )
    session.commit()


@bp.post("/batches/<batch_uid>/decrypt")
@require_roles(RoleCode.FINANCE_APPROVER)
def decrypt_batch(batch_uid: str):
    """Hands the evidence bundle to the sole holder of the CKKS secret key.

    Nothing decrypted is stored or logged on this side of the boundary. What
    comes back into the API is reconciliation metadata: whether the decrypted
    aggregate matched the signed control total, and by how much it differed.
    """
    session = db_session()
    user = current_user()
    batch = svc.load_batch(session, batch_uid)
    svc.assert_status(batch, BatchStatus.APPROVED_FOR_RELEASE)
    svc.assert_not_superseded(batch)

    body = svc.json_body()
    step_up_nonce = svc.text_field(body, "step_up_nonce", max_length=128)

    verification = svc.verify_batch_signature(
        session, batch, SignatureStage.HR_VERIFICATION
    )
    evidence = svc.build_decryption_evidence(session, batch)

    try:
        response = clients.decryption_service().decrypt_batch(evidence)
    except UpstreamRejected as exc:
        _reject_for_reconciliation(
            session, batch, user, f"The decryption service refused this batch: {exc.message}"
        )
        raise ValidationError(
            "The Finance Decryption Service refused this batch and it has been "
            "rejected. " + exc.message,
            code="reconciliation_failed",
            details={"upstream_code": exc.code},
        ) from exc

    reconciliation = response.get("reconciliation")
    if not isinstance(reconciliation, dict):
        reconciliation = {}
    # The decryption service reports "reconciled"/"delta"; older drafts of this
    # integration used "matched"/"difference". Accept either rather than turn a
    # successful reconciliation into a rejected batch over a key name.
    matched = bool(
        response.get("reconciled")
        or reconciliation.get("reconciled")
        or reconciliation.get("matched")
    )
    difference = reconciliation.get("delta", reconciliation.get("difference"))
    if not matched:
        reason = str(
            reconciliation.get("reason")
            or response.get("reason")
            or "The decrypted aggregate did not reconcile with the signed control total."
        )
        _reject_for_reconciliation(session, batch, user, reason)
        raise ValidationError(
            "The decrypted total did not reconcile with the signed control "
            "total. The batch has been rejected and no payment will be made.",
            code="reconciliation_failed",
            details={
                "difference": difference,
                "tolerance": reconciliation.get("tolerance"),
            },
        )

    transition = workflow.apply_transition(
        session,
        batch,
        target=BatchStatus.DECRYPTED,
        actor=user,
        step_up_nonce=step_up_nonce,
    )
    svc.record_transition(
        session,
        batch,
        transition,
        detail={
            "reconciled": True,
            "difference": difference,
            "tolerance": reconciliation.get("tolerance"),
            "signature_valid": verification["signature_valid"],
            "hash_matches": verification["hash_matches"],
        },
    )

    # Only the reconciliation verdict crosses back. The absolute decrypted
    # figure stays inside the decryption boundary: signed_control_total is the
    # one plaintext aggregate this tier is authorised to hold.
    return jsonify(
        {
            "batch": svc.batch_summary(session, batch, audience="finance"),
            "reconciliation": {
                "matched": True,
                "difference": difference,
                "tolerance": reconciliation.get("tolerance"),
                "employee_count": response.get("employee_count", batch.employee_count),
                "duration_ms": response.get("duration_ms"),
                "key_version_uid": batch.key_version.key_version_uid,
            },
            "signature_verification": verification,
        }
    )


# --------------------------------------------------------------------------
# Release to the bank
# --------------------------------------------------------------------------


def _bank_state(raw: Any) -> str:
    value = str(raw or "submitted").strip().lower()
    if value in _SUCCESSFUL_BANK_STATES:
        return PaymentState.SUCCESSFUL.value
    if value in _FAILED_BANK_STATES:
        return PaymentState.FAILED.value
    if value in _REJECTED_BANK_STATES:
        return PaymentState.REJECTED.value
    return PaymentState.SUBMITTED.value


def _timestamp(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def _bank_reference(response: dict[str, Any]) -> str:
    for key in ("payment_reference", "bank_reference", "reference"):
        value = response.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()[:100]
    raise UpstreamError(
        "The payment service did not return a bank reference.",
        code="missing_bank_reference",
    )


@bp.post("/batches/<batch_uid>/release")
@require_roles(RoleCode.FINANCE_APPROVER)
def release_batch(batch_uid: str):
    """Submits the payment instruction. Calling it twice pays once.

    The payment history is checked before anything else, so a client retrying a
    timed-out request gets the original bank reference back instead of a second
    instruction. A previously *failed* instruction does not block a retry --
    nothing was paid -- but an accepted one does.
    """
    session = db_session()
    user = current_user()
    batch = svc.load_batch(session, batch_uid)

    history = svc.payment_rows(session, batch.id)
    unsettled = {PaymentState.FAILED.value, PaymentState.REJECTED.value}
    accepted = next(
        (row for row in history if row["status"] not in unsettled), None
    )
    if accepted is not None:
        return jsonify(
            {
                "already_released": True,
                "payment": accepted,
                "payments": history,
                "batch": svc.batch_summary(session, batch, audience="finance"),
            }
        )

    svc.assert_status(batch, BatchStatus.DECRYPTED)
    svc.assert_not_superseded(batch)
    if batch.signed_control_total is None:
        raise ConflictError(
            "This batch has no signed control total to pay against.",
            code="missing_control_total",
        )

    response = clients.decryption_service().release_payment(
        batch_uid=batch.batch_uid, authorised_by=user.username
    )
    reference = _bank_reference(response)
    state = _bank_state(response.get("status"))
    submitted_at = _timestamp(response.get("submitted_at") or response.get("timestamp"))
    settled_at = _timestamp(response.get("settled_at"))
    message = response.get("message") or response.get("bank_message")

    payment = PaymentStatus(
        batch_id=batch.id,
        aggregate_amount=batch.signed_control_total,
        payment_reference=reference,
        status=state,
        bank_message=str(message)[:1000] if message else None,
        released_by_user_id=user.id,
        submitted_at=submitted_at or utcnow(),
        settled_at=settled_at
        or (utcnow() if state == PaymentState.SUCCESSFUL.value else None),
    )
    session.add(payment)
    session.flush()

    if state in {PaymentState.FAILED.value, PaymentState.REJECTED.value}:
        audit.record(
            session,
            action="batch.release_payment",
            outcome="failure",
            entity_type="payroll_batch",
            entity_id=batch.batch_uid,
            batch_id=batch.id,
            detail={"payment_reference": reference, "bank_state": state},
        )
        session.commit()
        raise ValidationError(
            "The bank did not accept this payment instruction. The batch remains "
            "decrypted and can be released again once the problem is resolved.",
            code="payment_not_accepted",
            details={"payment_reference": reference, "status": state},
        )

    transition = workflow.apply_transition(
        session, batch, target=BatchStatus.PAID, actor=user
    )
    svc.record_transition(
        session,
        batch,
        transition,
        detail={"payment_reference": reference, "bank_state": state},
    )
    rows = svc.payment_rows(session, batch.id)
    return jsonify(
        {
            "already_released": False,
            "payment": next(
                row for row in rows if row["payment_reference"] == reference
            ),
            "payments": rows,
            "batch": svc.batch_summary(session, batch, audience="finance"),
        }
    )


# --------------------------------------------------------------------------
# Supporting documents (FR9)
# --------------------------------------------------------------------------


@bp.get("/batches/<batch_uid>/documents")
@require_roles(
    RoleCode.FINANCE_MAKER,
    RoleCode.FINANCE_CHECKER,
    RoleCode.FINANCE_APPROVER,
    RoleCode.HR_MAKER,
    RoleCode.HR_CHECKER,
    RoleCode.SYSTEM_ADMINISTRATOR,
)
def list_documents(batch_uid: str):
    session = db_session()
    batch = svc.load_batch(session, batch_uid)
    return jsonify(
        {"batch_uid": batch.batch_uid, "documents": svc.batch_documents(session, batch)}
    )


@bp.post("/batches/<batch_uid>/documents")
@require_roles(
    RoleCode.FINANCE_MAKER,
    RoleCode.FINANCE_CHECKER,
    RoleCode.FINANCE_APPROVER,
    RoleCode.HR_MAKER,
    RoleCode.HR_CHECKER,
)
def add_document(batch_uid: str):
    """Records that a supporting document exists, not the document itself.

    Only the digest, the size and a label are stored. A supporting document can
    contain figures the reviewer is cleared for and this tier is not, so the
    file body never enters the application database.
    """
    session = db_session()
    user = current_user()
    batch = svc.load_batch(session, batch_uid)
    body = svc.json_body()

    document = BatchDocument(
        batch_id=batch.id,
        document_type=svc.text_field(body, "document_type", max_length=40) or "",
        filename=svc.text_field(body, "filename", max_length=200) or "",
        content_sha256=svc.hex64(body.get("content_sha256"), field="content_sha256"),
        size_bytes=int(svc.int_field(body, "size_bytes", minimum=0, maximum=2**31 - 1) or 0),
        note=svc.text_field(body, "note", required=False, max_length=2000),
        uploaded_by_user_id=user.id,
    )
    session.add(document)
    session.flush()

    audit.record(
        session,
        action="batch.document_registered",
        entity_type="batch_document",
        entity_id=document.id,
        batch_id=batch.id,
        detail={
            "document_type": document.document_type,
            "filename": document.filename,
            "content_sha256": document.content_sha256,
            "size_bytes": document.size_bytes,
        },
    )
    return (
        jsonify(
            {
                "batch_uid": batch.batch_uid,
                "documents": svc.batch_documents(session, batch),
            }
        ),
        201,
    )
