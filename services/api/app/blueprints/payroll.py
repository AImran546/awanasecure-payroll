"""Payroll batch endpoints (FR5-FR8).

The HR side of the workflow. The distinguishing property of these views is what
they refuse to handle: a salary figure never arrives here in plaintext and
never leaves here in plaintext. ``/preparation`` hands the browser the approved
operational inputs, the browser computes and encrypts, and ``/sign`` accepts
only ciphertext plus a signature over its digest.
"""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from typing import Any

from flask import Blueprint, jsonify, request
from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit, workflow
from app.extensions import db_session
from app.models import (
    AppUser,
    AuditLog,
    BatchSignature,
    BatchStatus,
    ClaimRequest,
    Employee,
    InputStatus,
    LeaveRequest,
    OvertimeRecord,
    PayrollBatch,
    PayrollLine,
    RoleCode,
    SignatureStage,
    utcnow,
)
from app.security import current_user, require_roles
from app.services import batch_service as svc
from awana_common.canonical import batch_ciphertext_hash, canonical_bytes, sha256_hex
from awana_common.errors import (
    ConflictError,
    ForbiddenError,
    UpstreamError,
    ValidationError,
    WorkflowError,
)
from awana_common.signing import SIGNATURE_ALGORITHM, verify_payload

bp = Blueprint("payroll", __name__, url_prefix="/api/v1/payroll")

#: Fields of the canonical signing payload, compared one at a time so that a
#: mismatch names the offending field instead of dumping two objects at a user.
_CANONICAL_FIELDS = (
    "batch_uid",
    "ciphertext_hash",
    "employee_ids",
    "key_version_uid",
    "line_count",
    "maker_user_id",
    "nonce",
    "packing_version",
    "period_month",
    "period_year",
    "signed_control_total",
    "signer_user_id",
    "stage",
)

_FINANCE_ROLE_CODES = frozenset(role.value for role in svc.FINANCE_ROLES)


def _period_from(body: dict[str, Any]) -> tuple[int, int]:
    year = svc.int_field(body, "period_year", minimum=2000, maximum=2999)
    month = svc.int_field(body, "period_month", minimum=1, maximum=12)
    return int(year or 0), int(month or 0)


def _day(value: date | None) -> str | None:
    return value.isoformat() if value is not None else None


# --------------------------------------------------------------------------
# Batch listing and creation
# --------------------------------------------------------------------------


@bp.get("/batches")
@require_roles(*svc.BATCH_VIEWER_ROLES)
def list_batches():
    session = db_session()
    query = select(PayrollBatch).order_by(
        PayrollBatch.period_year.desc(),
        PayrollBatch.period_month.desc(),
        PayrollBatch.id.desc(),
    )

    year = svc.query_int("year", minimum=2000, maximum=2999)
    month = svc.query_int("month", minimum=1, maximum=12)
    if year is not None:
        query = query.where(PayrollBatch.period_year == year)
    if month is not None:
        query = query.where(PayrollBatch.period_month == month)

    statuses = [value for value in request.args.getlist("status") if value]
    if statuses:
        allowed = {item.value for item in BatchStatus}
        unknown = sorted(set(statuses) - allowed)
        if unknown:
            raise ValidationError(
                "Unknown batch status filter.",
                code="unknown_status",
                details={"unknown": unknown, "allowed": sorted(allowed)},
            )
        query = query.where(PayrollBatch.status.in_(statuses))

    limit = svc.query_int("limit", minimum=1, maximum=200) or 50
    offset = svc.query_int("offset", minimum=0) or 0
    batches = session.execute(query.limit(limit).offset(offset)).unique().scalars().all()

    return jsonify(
        {
            "batches": [svc.batch_brief(batch) for batch in batches],
            "limit": limit,
            "offset": offset,
        }
    )


@bp.post("/batches")
@require_roles(RoleCode.HR_MAKER)
def create_batch():
    session = db_session()
    body = svc.json_body()
    year, month = _period_from(body)
    budget = svc.money_field(body, "budget_amount", required=False)
    if budget is not None and budget < 0:
        raise ValidationError("'budget_amount' cannot be negative.", code="field_range")

    # Operational inputs must be settled before a payroll run opens; a claim
    # approved half-way through a run would otherwise silently miss the batch.
    from app.blueprints.operational import period_readiness

    readiness = period_readiness(session, year, month)
    if not bool(readiness.get("ready", readiness.get("is_ready", False))):
        raise ConflictError(
            "Operational inputs for this period are not ready for payroll.",
            code="period_not_ready",
            details={"readiness": readiness},
        )

    existing = _open_batch_for_period(session, year, month)
    if existing is not None:
        raise ConflictError(
            f"Batch {existing.batch_uid} is already open for {year}-{month:02d}.",
            code="period_already_open",
            details={"batch_uid": existing.batch_uid, "status": existing.status},
        )

    key_version = svc.active_key_version(session)
    batch = PayrollBatch(
        batch_uid=svc.next_batch_uid(session, year, month),
        period_year=year,
        period_month=month,
        key_version_id=key_version.id,
        packing_version=key_version.packing_version,
        status=BatchStatus.DRAFT.value,
        employee_count=0,
        budget_amount=budget,
    )
    session.add(batch)
    session.flush()

    audit.record(
        session,
        action="batch.create",
        entity_type="payroll_batch",
        entity_id=batch.batch_uid,
        batch_id=batch.id,
        detail={
            "period_year": year,
            "period_month": month,
            "key_version_uid": key_version.key_version_uid,
            "budget_amount": svc.money(budget),
        },
    )
    return jsonify({"batch": svc.batch_summary(session, batch, audience="hr")}), 201


def _open_batch_for_period(session: Session, year: int, month: int) -> PayrollBatch | None:
    return session.execute(
        select(PayrollBatch).where(
            PayrollBatch.period_year == year,
            PayrollBatch.period_month == month,
            PayrollBatch.status.notin_(
                [BatchStatus.VOIDED.value, BatchStatus.REJECTED.value]
            ),
        )
    ).scalar_one_or_none()


@bp.get("/batches/<batch_uid>")
@require_roles(*svc.BATCH_VIEWER_ROLES)
def get_batch(batch_uid: str):
    session = db_session()
    user = current_user()
    batch = svc.load_batch(session, batch_uid)
    audience = "finance" if user.role.code in _FINANCE_ROLE_CODES else "hr"
    summary = svc.batch_summary(session, batch, audience=audience)
    summary["allowed_transitions"] = workflow.allowed_targets(batch.status, user.role.code)
    return jsonify({"batch": summary})


# --------------------------------------------------------------------------
# Preparation: approved operational inputs, never a salary figure
# --------------------------------------------------------------------------


def _approved(model, year: int, month: int):
    return (
        select(model)
        .where(
            model.period_year == year,
            model.period_month == month,
            model.status == InputStatus.APPROVED.value,
        )
        .order_by(model.employee_id.asc(), model.id.asc())
    )


@bp.get("/batches/<batch_uid>/preparation")
@require_roles(RoleCode.HR_MAKER, RoleCode.HR_CHECKER)
def preparation(batch_uid: str):
    """Inputs for the browser to build the draft with.

    Everything returned here is an *input* to the calculation -- headcount,
    approved overtime hours, approved claims, approved unpaid leave. The
    calculation itself, and therefore every salary figure, exists only in the
    HR browser until the checker encrypts and signs it.
    """
    session = db_session()
    batch = svc.load_batch(session, batch_uid)
    year, month = int(batch.period_year), int(batch.period_month)

    employees = (
        session.execute(
            select(Employee)
            .where(Employee.active.is_(True))
            .order_by(Employee.employee_no.asc())
        )
        .scalars()
        .all()
    )
    overtime = session.execute(_approved(OvertimeRecord, year, month)).scalars().all()
    claims = session.execute(_approved(ClaimRequest, year, month)).scalars().all()
    unpaid_leave = (
        session.execute(
            _approved(LeaveRequest, year, month).where(LeaveRequest.unpaid.is_(True))
        )
        .scalars()
        .all()
    )

    overtime_by_employee: dict[str, dict[str, str]] = {}
    for record in overtime:
        bucket = overtime_by_employee.setdefault(str(record.employee_id), {})
        multiplier = f"{Decimal(str(record.multiplier)).quantize(Decimal('0.1')):f}"
        running = Decimal(bucket.get(multiplier, "0")) + Decimal(str(record.hours))
        bucket[multiplier] = f"{running:f}"

    unpaid_days_by_employee: dict[str, str] = {}
    for record in unpaid_leave:
        key = str(record.employee_id)
        running = Decimal(unpaid_days_by_employee.get(key, "0")) + Decimal(str(record.days))
        unpaid_days_by_employee[key] = f"{running:f}"

    claim_total_by_employee: dict[str, str] = {}
    for record in claims:
        key = str(record.employee_id)
        running = Decimal(claim_total_by_employee.get(key, "0")) + Decimal(str(record.amount))
        claim_total_by_employee[key] = svc.money(running) or "0.00"

    return jsonify(
        {
            "batch": svc.batch_brief(batch),
            "period": {"year": year, "month": month},
            "packing_version": batch.packing_version,
            "key_version_uid": batch.key_version.key_version_uid,
            "max_batch_lines": svc.max_batch_lines(),
            "employees": [
                {
                    "id": employee.id,
                    "employee_no": employee.employee_no,
                    "name": employee.name,
                    "position": employee.position,
                    "department": employee.department,
                    "hrdf_applicable": employee.hrdf_applicable,
                    "date_joined": _day(employee.date_joined),
                }
                for employee in employees
            ],
            "overtime": [
                {
                    "id": record.id,
                    "employee_id": record.employee_id,
                    "work_date": _day(record.work_date),
                    "hours": f"{Decimal(str(record.hours)):f}",
                    "multiplier": f"{Decimal(str(record.multiplier)).quantize(Decimal('0.1')):f}",
                }
                for record in overtime
            ],
            "overtime_hours_by_multiplier": overtime_by_employee,
            "claims": [
                {
                    "id": record.id,
                    "employee_id": record.employee_id,
                    "claim_type": record.claim_type,
                    "amount": svc.money(record.amount),
                    "incurred_on": _day(record.incurred_on),
                    "receipt_reference": record.receipt_reference,
                }
                for record in claims
            ],
            "claim_total_by_employee": claim_total_by_employee,
            "unpaid_leave": [
                {
                    "id": record.id,
                    "employee_id": record.employee_id,
                    "leave_type": record.leave_type,
                    "start_date": _day(record.start_date),
                    "end_date": _day(record.end_date),
                    "days": f"{Decimal(str(record.days)):f}",
                }
                for record in unpaid_leave
            ],
            "unpaid_leave_days_by_employee": unpaid_days_by_employee,
        }
    )


# --------------------------------------------------------------------------
# Submit for check
# --------------------------------------------------------------------------


@bp.post("/batches/<batch_uid>/submit-for-check")
@require_roles(RoleCode.HR_MAKER)
def submit_for_check(batch_uid: str):
    """Commits the HR Maker to a roster without persisting the draft itself.

    Only the employee ids travel. The computed figures stay in the maker's
    browser until the checker encrypts and signs them, which is what keeps the
    plaintext out of this process entirely.
    """
    session = db_session()
    user = current_user()
    batch = svc.load_batch(session, batch_uid)
    workflow.assert_mutable(batch)
    svc.assert_status(batch, BatchStatus.DRAFT)
    svc.assert_not_superseded(batch)

    body = svc.json_body()
    raw_ids = body.get("employee_ids")
    if not isinstance(raw_ids, list) or not raw_ids:
        raise ValidationError(
            "'employee_ids' must be a non-empty list of employee ids.",
            code="field_required",
        )
    try:
        employee_ids = sorted({int(value) for value in raw_ids})
    except (TypeError, ValueError) as exc:
        raise ValidationError(
            "'employee_ids' must contain whole numbers.", code="field_invalid"
        ) from exc
    if len(employee_ids) != len(raw_ids):
        raise ValidationError(
            "'employee_ids' contains duplicates.", code="duplicate_employee"
        )

    limit = svc.max_batch_lines()
    if len(employee_ids) > limit:
        raise ValidationError(
            f"A payroll batch may contain at most {limit} employees.",
            code="batch_too_large",
        )

    employees = svc.load_employees(session, employee_ids)
    missing = [value for value in employee_ids if value not in employees]
    if missing:
        raise ValidationError(
            "Some employees on this batch do not exist.",
            code="unknown_employee",
            details={"employee_ids": missing},
        )
    inactive = [value for value in employee_ids if not employees[value].active]
    if inactive:
        raise ValidationError(
            "Some employees on this batch are deactivated.",
            code="inactive_employee",
            details={"employee_ids": inactive},
        )

    batch.employee_count = len(employee_ids)
    transition = workflow.apply_transition(
        session, batch, target=BatchStatus.PENDING_HR_CHECK, actor=user
    )
    svc.record_transition(
        session,
        batch,
        transition,
        detail={"employee_ids": employee_ids, "employee_count": len(employee_ids)},
    )
    return jsonify({"batch": svc.batch_summary(session, batch, audience="hr")})


# --------------------------------------------------------------------------
# Verify and sign (FR6) plus the homomorphic stage (FR7)
# --------------------------------------------------------------------------


def _compare_canonical(submitted: Any, rebuilt: dict[str, Any]) -> None:
    if not isinstance(submitted, dict):
        raise ValidationError(
            "'canonical_payload' must be a JSON object.", code="field_invalid"
        )
    unexpected = sorted(set(submitted) - set(_CANONICAL_FIELDS))
    if unexpected:
        raise ValidationError(
            "The signed statement carries fields this server does not recognise.",
            code="canonical_payload_mismatch",
            details={"unexpected_fields": unexpected},
        )
    mismatched = [
        field for field in _CANONICAL_FIELDS if submitted.get(field) != rebuilt[field]
    ]
    if mismatched:
        # Field names only. The client is told what disagreed, not what the
        # server-side value was, so this cannot be used to probe the batch.
        raise ValidationError(
            "The signed statement does not match this batch as the server "
            "recorded it. Nothing has been signed.",
            code="canonical_payload_mismatch",
            details={"mismatched_fields": mismatched},
        )


def _journal_failure(
    session: Session,
    *,
    action: str,
    batch_id: int,
    batch_uid: str,
    detail: dict[str, Any],
) -> None:
    """Discards the in-flight work, then records why it was discarded.

    The failure entry has to survive the rollback that undoes the request, so
    it is written and committed in a transaction of its own.
    """
    session.rollback()
    audit.record(
        session,
        action=action,
        outcome="failure",
        entity_type="payroll_batch",
        entity_id=batch_uid,
        batch_id=batch_id,
        detail=detail,
    )
    session.commit()


def _run_computation_or_rollback(
    session: Session, batch: PayrollBatch, actor: AppUser
) -> dict[str, Any]:
    """Runs the HE stage; on failure leaves the database exactly as it was.

    A batch left `signed` but uncomputed is the worst outcome available here:
    it is immutable, so it can no longer be corrected in place, and it has no
    encrypted aggregate for Finance to reconcile against.
    """
    batch_id, batch_uid = batch.id, batch.batch_uid
    try:
        return svc.run_homomorphic_computation(session, batch)
    except Exception as exc:  # noqa: BLE001 - re-raised as a clean 502 below
        reason = str(getattr(exc, "message", "") or exc)
        _journal_failure(
            session,
            action="batch.homomorphic_compute",
            batch_id=batch_id,
            batch_uid=batch_uid,
            detail={
                "error_code": str(getattr(exc, "code", "he_engine_failed")),
                "reason": reason[:300],
                "actor_user_id": actor.id,
            },
        )
        raise UpstreamError(
            "The homomorphic processing engine could not complete this batch. "
            "Nothing was signed or stored; retry once the engine is available.",
            code="he_engine_unavailable",
            details={"batch_uid": batch_uid},
        ) from exc


def _advance_to_finance(
    session: Session, batch: PayrollBatch, actor: AppUser, timings: dict[str, Any]
) -> None:
    computed = workflow.apply_transition(
        session, batch, target=BatchStatus.COMPUTED, actor=actor
    )
    svc.record_transition(
        session,
        batch,
        computed,
        detail={
            "engine": timings["engine"],
            "line_count": timings["line_count"],
            "total_ms": timings["total_ms"],
            "aggregate_total_sha256": timings["aggregate_total_sha256"],
        },
    )
    released = workflow.apply_transition(
        session, batch, target=BatchStatus.PENDING_FINANCE_MAKER, actor=actor
    )
    svc.record_transition(session, batch, released)


@bp.post("/batches/<batch_uid>/sign")
@require_roles(RoleCode.HR_CHECKER)
def sign_batch(batch_uid: str):
    """Verify & Sign: the only door ciphertext enters this system through."""
    session = db_session()
    user = current_user()
    batch = svc.load_batch(session, batch_uid)
    batch_id = batch.id

    # 1. A signed batch is immutable; signing one twice is not a correction.
    workflow.assert_mutable(batch)
    svc.assert_status(batch, BatchStatus.PENDING_HR_CHECK)
    svc.assert_not_superseded(batch)

    body = svc.json_body()
    step_up_nonce = svc.text_field(body, "step_up_nonce", max_length=128) or ""
    control_total = svc.money_field(body, "signed_control_total")
    if control_total is None or control_total < 0:
        raise ValidationError(
            "'signed_control_total' must be a non-negative decimal string.",
            code="field_range",
        )
    claimed_hash = svc.hex64(body.get("ciphertext_hash"), field="ciphertext_hash")
    signature_b64 = svc.text_field(body, "signature_b64", max_length=200)
    signature_value = svc.decode_b64(signature_b64, field="signature_b64")

    # 2. Segregation of duties, re-checked here as well as in the workflow guard.
    if batch.maker_user_id is not None and user.id == batch.maker_user_id:
        raise ForbiddenError(
            "The HR Checker must be a different user from the HR Maker who "
            "prepared this batch.",
            code="segregation_of_duties",
        )
    if user.signing_public_key is None:
        raise ValidationError(
            "You have no approval key registered. Enrol a signing key before "
            "verifying a payroll batch.",
            code="no_signing_key",
        )

    # 3. The roster must be exactly the one the maker submitted.
    raw_lines = body.get("lines")
    if not isinstance(raw_lines, list) or not raw_lines:
        raise ValidationError(
            "'lines' must be a non-empty list of encrypted payroll lines.",
            code="field_required",
        )
    if len(raw_lines) != batch.employee_count:
        raise ValidationError(
            "The number of encrypted lines does not match the submitted batch.",
            code="line_count_mismatch",
            details={"expected": batch.employee_count, "received": len(raw_lines)},
        )

    parsed: dict[int, bytes] = {}
    for index, item in enumerate(raw_lines):
        if not isinstance(item, dict):
            raise ValidationError(f"Line {index} is not an object.", code="field_invalid")
        employee_id = int(svc.int_field(item, "employee_id", minimum=1) or 0)
        if employee_id in parsed:
            raise ValidationError(
                "The same employee appears twice in this batch.",
                code="duplicate_employee",
                details={"employee_id": employee_id},
            )
        ciphertext = svc.decode_b64(item.get("ciphertext_b64"), field="ciphertext_b64")
        if not ciphertext:
            raise ValidationError(
                f"Line {index} carries an empty ciphertext.", code="field_invalid"
            )
        parsed[employee_id] = ciphertext

    expected_ids = svc.submitted_employee_ids(session, batch)
    if sorted(parsed) != expected_ids:
        raise ValidationError(
            "The employees in this signed batch differ from the ones submitted "
            "for checking.",
            code="roster_mismatch",
        )

    employees = svc.load_employees(session, expected_ids)
    unknown = [value for value in expected_ids if value not in employees]
    if unknown:
        raise ValidationError(
            "Some employees on this batch no longer exist.",
            code="unknown_employee",
            details={"employee_ids": unknown},
        )

    # 4. Persist the ciphertext. This is the only salary storage in the system.
    for line_index, employee_id in enumerate(expected_ids):
        ciphertext = parsed[employee_id]
        session.add(
            PayrollLine(
                batch_id=batch.id,
                employee_id=employee_id,
                line_index=line_index,
                packed_components_ct=ciphertext,
                packed_components_sha256=sha256_hex(ciphertext),
                packed_components_bytes=len(ciphertext),
            )
        )
    session.flush()

    # 5. The digest is recomputed from what was stored, not accepted as given.
    recomputed_hash = batch_ciphertext_hash(
        [(employee_id, parsed[employee_id]) for employee_id in expected_ids]
    )
    if recomputed_hash != claimed_hash:
        raise ValidationError(
            "The ciphertext digest does not match the ciphertext received.",
            code="ciphertext_hash_mismatch",
        )
    batch.ciphertext_hash = recomputed_hash
    batch.signed_control_total = control_total

    # 6. The server decides what a signature over this batch is allowed to say.
    rebuilt = svc.build_canonical_payload(
        batch,
        signer_user_id=user.id,
        stage=SignatureStage.HR_VERIFICATION,
        nonce=step_up_nonce,
        employee_ids=expected_ids,
        ciphertext_hash=recomputed_hash,
        signed_control_total=batch.signed_control_total,
    )
    _compare_canonical(body.get("canonical_payload"), rebuilt)

    # 7. Verify against the signer's enrolled public key.
    payload_bytes = canonical_bytes(rebuilt)
    if not verify_payload(user.signing_public_key, payload_bytes, signature_value):
        _journal_failure(
            session,
            action="batch.verify_and_sign",
            batch_id=batch_id,
            batch_uid=batch_uid,
            detail={"reason": "signature_invalid", "signer_user_id": user.id},
        )
        raise ValidationError(
            "The approval signature did not verify against your enrolled key. "
            "Nothing has been stored.",
            code="signature_invalid",
        )

    # 8. Record the signature as evidence.
    session.add(
        BatchSignature(
            batch_id=batch.id,
            signer_user_id=user.id,
            signer_role=user.role.code,
            stage=SignatureStage.HR_VERIFICATION.value,
            algorithm=user.signing_algorithm or SIGNATURE_ALGORITHM,
            canonical_payload=rebuilt,
            payload_sha256=sha256_hex(payload_bytes),
            signature_value=signature_value,
            signer_public_key=user.signing_public_key,
        )
    )
    session.flush()

    # 9. Only now does the batch become immutable.
    signed = workflow.apply_transition(
        session,
        batch,
        target=BatchStatus.SIGNED,
        actor=user,
        step_up_nonce=step_up_nonce,
    )
    svc.record_transition(
        session,
        batch,
        signed,
        detail={
            "ciphertext_hash": recomputed_hash,
            "line_count": len(expected_ids),
            "signed_control_total": svc.money(batch.signed_control_total),
            "payload_sha256": sha256_hex(payload_bytes),
        },
    )

    # 10. Compute immediately, or undo everything above.
    timings = _run_computation_or_rollback(session, batch, user)
    _advance_to_finance(session, batch, user, timings)

    return jsonify(
        {
            "batch": svc.batch_summary(session, batch, audience="hr"),
            "computation": timings,
        }
    )


@bp.post("/batches/<batch_uid>/compute")
@require_roles(RoleCode.HR_CHECKER, RoleCode.SYSTEM_ADMINISTRATOR)
def compute_batch(batch_uid: str):
    """Retry path for a batch whose HE stage failed after signing.

    Reachable only from `signed`. The rollback inside `/sign` makes this rare,
    but a process killed between the transition and the response would leave a
    batch here, and a signed batch can never be signed a second time.
    """
    session = db_session()
    user = current_user()
    batch = svc.load_batch(session, batch_uid)
    svc.assert_status(batch, BatchStatus.SIGNED)
    svc.assert_not_superseded(batch)

    svc.verify_batch_signature(session, batch, SignatureStage.HR_VERIFICATION)
    timings = _run_computation_or_rollback(session, batch, user)
    _advance_to_finance(session, batch, user, timings)

    return jsonify(
        {
            "batch": svc.batch_summary(session, batch, audience="hr"),
            "computation": timings,
        }
    )


# --------------------------------------------------------------------------
# Void and replace (FR8)
# --------------------------------------------------------------------------


@bp.post("/batches/<batch_uid>/void")
@require_roles(RoleCode.HR_CHECKER, RoleCode.HR_MAKER, RoleCode.SYSTEM_ADMINISTRATOR)
def void_batch(batch_uid: str):
    """Voiding preserves everything. Nothing is deleted, ever.

    The ciphertext and the signatures stay exactly where they are: the point of
    void-and-replace is that the original remains verifiable evidence of what
    was approved, by whom, and over which bytes.
    """
    session = db_session()
    batch = svc.load_batch(session, batch_uid)
    body = svc.json_body()
    reason = svc.text_field(body, "reason", max_length=2000)

    if BatchStatus(batch.status) not in workflow.VOIDABLE_FROM:
        raise WorkflowError(
            f"A batch in state '{batch.status}' cannot be voided.",
            code="not_voidable",
            details={
                "status": batch.status,
                "voidable_from": sorted(item.value for item in workflow.VOIDABLE_FROM),
            },
        )

    now = utcnow()
    previous_status = batch.status
    batch.status = BatchStatus.VOIDED.value
    batch.voided_at = now
    batch.void_reason = reason
    batch.updated_at = now

    audit.record(
        session,
        action="batch.void",
        entity_type="payroll_batch",
        entity_id=batch.batch_uid,
        batch_id=batch.id,
        detail={
            "from": previous_status,
            "to": BatchStatus.VOIDED.value,
            "reason": reason,
            "ciphertext_preserved": batch.ciphertext_hash is not None,
            "signatures_preserved": True,
        },
    )
    return jsonify({"batch": svc.batch_summary(session, batch, audience="hr")})


@bp.post("/batches/<batch_uid>/replace")
@require_roles(RoleCode.HR_MAKER)
def replace_batch(batch_uid: str):
    session = db_session()
    original = svc.load_batch(session, batch_uid)

    if original.status not in {BatchStatus.VOIDED.value, BatchStatus.REJECTED.value}:
        raise WorkflowError(
            "Only a voided or rejected batch can be replaced. Void this batch "
            "first if it needs correcting.",
            code="not_replaceable",
            details={"status": original.status},
        )
    svc.assert_not_superseded(original)

    year, month = int(original.period_year), int(original.period_month)
    blocking = _open_batch_for_period(session, year, month)
    if blocking is not None:
        raise ConflictError(
            f"Batch {blocking.batch_uid} is already open for {year}-{month:02d}.",
            code="period_already_open",
            details={"batch_uid": blocking.batch_uid, "status": blocking.status},
        )

    key_version = svc.active_key_version(session)
    replacement = PayrollBatch(
        batch_uid=svc.next_batch_uid(session, year, month),
        period_year=year,
        period_month=month,
        key_version_id=key_version.id,
        packing_version=key_version.packing_version,
        status=BatchStatus.DRAFT.value,
        employee_count=0,
        budget_amount=original.budget_amount,
        supersedes_batch_id=original.id,
    )
    session.add(replacement)
    session.flush()
    original.superseded_by_batch_id = replacement.id
    original.updated_at = utcnow()

    audit.record(
        session,
        action="batch.replace",
        entity_type="payroll_batch",
        entity_id=replacement.batch_uid,
        batch_id=replacement.id,
        detail={
            "supersedes_batch_uid": original.batch_uid,
            "supersedes_status": original.status,
            "period_year": year,
            "period_month": month,
            "key_version_uid": key_version.key_version_uid,
        },
    )
    return (
        jsonify(
            {
                "batch": svc.batch_summary(session, replacement, audience="hr"),
                "supersedes": svc.batch_brief(original),
            }
        ),
        201,
    )


# --------------------------------------------------------------------------
# Timeline
# --------------------------------------------------------------------------


@bp.get("/batches/<batch_uid>/timeline")
@require_roles(*svc.BATCH_VIEWER_ROLES)
def timeline(batch_uid: str):
    session = db_session()
    batch = svc.load_batch(session, batch_uid)
    limit = svc.query_int("limit", minimum=1, maximum=500) or 200

    entries = (
        session.execute(
            select(AuditLog)
            .where(AuditLog.batch_id == batch.id)
            .order_by(AuditLog.seq.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    return jsonify(
        {
            "batch_uid": batch.batch_uid,
            "entries": [
                {
                    "seq": entry.seq,
                    "action": entry.action,
                    "outcome": entry.outcome,
                    "actor_username": entry.actor_username,
                    "actor_role": entry.actor_role,
                    "entity_type": entry.entity_type,
                    "entity_id": entry.entity_id,
                    "detail": entry.detail or {},
                    "entry_hash": entry.entry_hash,
                    "created_at": svc.iso(entry.created_at),
                }
                for entry in entries
            ],
        }
    )
