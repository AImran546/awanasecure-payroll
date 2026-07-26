"""Operational payroll inputs and the FR3 readiness gate.

Attendance, leave, claims and overtime share one lifecycle -- draft, submitted,
approved or rejected -- so they share one implementation. The differences that
actually matter (which model, which pydantic schema, which fields are editable,
how a row is summarised) are data in ``REGISTRY`` rather than four near-copies
of the same view; a fifth input type is a registry entry, not a new blueprint.

Segregation of duties is structural here too. The HR Maker creates and submits
and can never decide; the HR Manager decides and can never create. That is
expressed with ``@require_roles`` on each view, which is a server-side decision
on every request -- hiding the button in the UI is cosmetic.

``period_readiness`` is the gate FR3 requires: payroll may not proceed for a
period while any operational record for it is still ``draft`` or ``submitted``.
The payroll blueprint imports the same function, so "is this period ready" has
exactly one answer.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime
from decimal import Decimal
from typing import Any, Callable

from flask import Blueprint, jsonify, request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit
from app.extensions import db_session
from app.models import (
    AttendanceRecord,
    ClaimRequest,
    Employee,
    InputStatus,
    LeaveRequest,
    OvertimeRecord,
    RoleCode,
    utcnow,
)
from app.schemas import (
    AttendanceCreate,
    AttendanceUpdate,
    ClaimCreate,
    ClaimUpdate,
    DecisionBody,
    LeaveCreate,
    LeaveUpdate,
    OvertimeCreate,
    OvertimeUpdate,
    parse_body,
)
from app.security import current_user, require_roles
from awana_common.errors import ConflictError, NotFoundError, ValidationError

bp = Blueprint("operational", __name__, url_prefix="/api/v1/operational")

MAKER_ROLES = (RoleCode.HR_MAKER,)
DECIDER_ROLES = (RoleCode.HR_MANAGER,)
READ_ROLES = (RoleCode.HR_MAKER, RoleCode.HR_MANAGER, RoleCode.HR_CHECKER)

#: A period is not ready for payroll while anything is still in flight.
BLOCKING_STATUSES = (InputStatus.DRAFT.value, InputStatus.SUBMITTED.value)

DEFAULT_PAGE_SIZE = 50
MAX_PAGE_SIZE = 500


def _iso(value: datetime | date | None) -> str | None:
    return value.isoformat() if value is not None else None


def _money(value: Decimal | None) -> str | None:
    """Money leaves this service as a decimal string, never as a float."""
    return None if value is None else f"{Decimal(value):.2f}"


def _quantity(value: Decimal | None) -> str | None:
    """Days and hours, at the same two places the request schema accepts."""
    return None if value is None else f"{Decimal(value):.2f}"


def _rate(value: Decimal | None) -> str | None:
    """Overtime multiplier, formatted so a GET round-trips into a PATCH."""
    return None if value is None else f"{Decimal(value):.1f}"


# --------------------------------------------------------------------------
# Registry
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class RecordKind:
    kind: str
    model: type
    create_schema: type
    update_schema: type
    #: Fields a create body maps straight onto the ORM row.
    create_fields: tuple[str, ...]
    #: Fields an HR Maker may still edit while the record is a draft.
    editable_fields: tuple[str, ...]
    #: Columns holding a Numeric, which arrive as strings and are stored as
    #: ``Decimal`` -- a float must never reach a monetary or quantity column.
    decimal_fields: tuple[str, ...]
    summary: Callable[[Any], dict[str, Any]]
    #: True where the schema carries a unique (employee, year, month) index.
    one_per_employee_period: bool = False


def _attendance_summary(row: AttendanceRecord) -> dict[str, Any]:
    return {
        "days_present": _quantity(row.days_present),
        "days_absent": _quantity(row.days_absent),
        "remarks": row.remarks,
    }


def _leave_summary(row: LeaveRequest) -> dict[str, Any]:
    return {
        "leave_type": row.leave_type,
        "start_date": _iso(row.start_date),
        "end_date": _iso(row.end_date),
        "days": _quantity(row.days),
        "unpaid": row.unpaid,
        "reason": row.reason,
    }


def _claim_summary(row: ClaimRequest) -> dict[str, Any]:
    return {
        "claim_type": row.claim_type,
        "amount": _money(row.amount),
        "incurred_on": _iso(row.incurred_on),
        "description": row.description,
        "receipt_reference": row.receipt_reference,
    }


def _overtime_summary(row: OvertimeRecord) -> dict[str, Any]:
    return {
        "work_date": _iso(row.work_date),
        "hours": _quantity(row.hours),
        "multiplier": _rate(row.multiplier),
        "justification": row.justification,
    }


REGISTRY: dict[str, RecordKind] = {
    "attendance": RecordKind(
        kind="attendance",
        model=AttendanceRecord,
        create_schema=AttendanceCreate,
        update_schema=AttendanceUpdate,
        create_fields=(
            "employee_id",
            "period_year",
            "period_month",
            "days_present",
            "days_absent",
            "remarks",
        ),
        editable_fields=("days_present", "days_absent", "remarks"),
        decimal_fields=("days_present", "days_absent"),
        summary=_attendance_summary,
        one_per_employee_period=True,
    ),
    "leave": RecordKind(
        kind="leave",
        model=LeaveRequest,
        create_schema=LeaveCreate,
        update_schema=LeaveUpdate,
        create_fields=(
            "employee_id",
            "period_year",
            "period_month",
            "leave_type",
            "start_date",
            "end_date",
            "days",
            "unpaid",
            "reason",
        ),
        editable_fields=(
            "leave_type",
            "start_date",
            "end_date",
            "days",
            "unpaid",
            "reason",
        ),
        decimal_fields=("days",),
        summary=_leave_summary,
    ),
    "claims": RecordKind(
        kind="claims",
        model=ClaimRequest,
        create_schema=ClaimCreate,
        update_schema=ClaimUpdate,
        create_fields=(
            "employee_id",
            "period_year",
            "period_month",
            "claim_type",
            "amount",
            "incurred_on",
            "description",
            "receipt_reference",
        ),
        editable_fields=(
            "claim_type",
            "amount",
            "incurred_on",
            "description",
            "receipt_reference",
        ),
        decimal_fields=("amount",),
        summary=_claim_summary,
    ),
    "overtime": RecordKind(
        kind="overtime",
        model=OvertimeRecord,
        create_schema=OvertimeCreate,
        update_schema=OvertimeUpdate,
        create_fields=(
            "employee_id",
            "period_year",
            "period_month",
            "work_date",
            "hours",
            "multiplier",
            "justification",
        ),
        editable_fields=("work_date", "hours", "multiplier", "justification"),
        decimal_fields=("hours", "multiplier"),
        summary=_overtime_summary,
    ),
}


def resolve_kind(kind: str) -> RecordKind:
    entry = REGISTRY.get(kind)
    if entry is None:
        raise NotFoundError(
            "Unknown operational record type.",
            code="unknown_record_type",
            details={"supported": sorted(REGISTRY)},
        )
    return entry


# --------------------------------------------------------------------------
# Serialisation
# --------------------------------------------------------------------------


def serialise(entry: RecordKind, row: Any, employee: Employee | None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": row.id,
        "kind": entry.kind,
        "employee_id": row.employee_id,
        "employee_no": employee.employee_no if employee else None,
        "employee_name": employee.name if employee else None,
        "department": employee.department if employee else None,
        "period_year": row.period_year,
        "period_month": row.period_month,
        "status": row.status,
        "manager_comment": row.manager_comment,
        "submitted_by_user_id": row.submitted_by_user_id,
        "submitted_at": _iso(row.submitted_at),
        "decided_by_user_id": row.decided_by_user_id,
        "decided_at": _iso(row.decided_at),
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
    }
    payload.update(entry.summary(row))
    return payload


def _employees_for(session: Session, rows: list[Any]) -> dict[int, Employee]:
    ids = {row.employee_id for row in rows}
    if not ids:
        return {}
    found = (
        session.execute(select(Employee).where(Employee.id.in_(ids))).scalars().all()
    )
    return {employee.id: employee for employee in found}


# --------------------------------------------------------------------------
# Readiness (FR3 gate)
# --------------------------------------------------------------------------


def status_counts(session: Session, year: int, month: int) -> dict[str, dict[str, int]]:
    """Per-kind, per-status counts for one payroll period."""
    counts: dict[str, dict[str, int]] = {}
    for name, entry in REGISTRY.items():
        tally = {status.value: 0 for status in InputStatus}
        rows = session.execute(
            select(entry.model.status, func.count())
            .where(
                entry.model.period_year == year,
                entry.model.period_month == month,
            )
            .group_by(entry.model.status)
        ).all()
        for status_value, count in rows:
            tally[str(status_value)] = int(count)
        counts[name] = tally
    return counts


def period_readiness(session: Session, year: int, month: int) -> dict[str, Any]:
    """Whether payroll may proceed for ``year``/``month`` (FR3).

    The payroll blueprint calls this before a batch may leave draft, so the
    answer to "are the operational inputs settled" is computed in one place
    rather than approximated twice.
    """
    counts = status_counts(session, year, month)

    blocking = [
        {"kind": kind, "status": status, "count": tally[status]}
        for kind, tally in counts.items()
        for status in BLOCKING_STATUSES
        if tally[status] > 0
    ]
    totals = {
        status.value: sum(tally[status.value] for tally in counts.values())
        for status in InputStatus
    }
    return {
        "period_year": year,
        "period_month": month,
        "ready": not blocking,
        "blocking": blocking,
        "counts": counts,
        "totals": totals,
    }


# --------------------------------------------------------------------------
# Query-parameter helpers
# --------------------------------------------------------------------------


def _int_param(name: str, default: int, *, minimum: int, maximum: int) -> int:
    raw = (request.args.get(name) or "").strip()
    if raw == "":
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValidationError(
            f"{name} must be an integer.", code="invalid_query_parameter"
        ) from exc
    return max(minimum, min(maximum, value))


def _required_period() -> tuple[int, int]:
    today = utcnow()
    year = _int_param("year", today.year, minimum=2000, maximum=2999)
    month = _int_param("month", today.month, minimum=1, maximum=12)
    return year, month


def _status_param() -> str | None:
    raw = (request.args.get("status") or "").strip().lower()
    if raw == "":
        return None
    allowed = {status.value for status in InputStatus}
    if raw not in allowed:
        raise ValidationError(
            "Unknown status filter.",
            code="invalid_query_parameter",
            details={"supported": sorted(allowed)},
        )
    return raw


def _coerce(entry: RecordKind, field: str, value: Any) -> Any:
    """Numeric columns take a ``Decimal``; the schemas hand us a string."""
    if field in entry.decimal_fields and value is not None:
        return Decimal(str(value))
    return value


def _load(session: Session, entry: RecordKind, record_id: int) -> Any:
    row = session.get(entry.model, record_id)
    if row is None:
        raise NotFoundError("No such record.", code="record_not_found")
    return row


def _with_employee(session: Session, entry: RecordKind, row: Any) -> dict[str, Any]:
    return serialise(entry, row, session.get(Employee, row.employee_id))


def _audit_detail(entry: RecordKind, row: Any, **extra: Any) -> dict[str, Any]:
    detail = {
        "kind": entry.kind,
        "record_id": row.id,
        "employee_id": row.employee_id,
        "period_year": row.period_year,
        "period_month": row.period_month,
        "status": row.status,
    }
    detail.update(extra)
    return detail


def _require_employee(session: Session, employee_id: int) -> Employee:
    employee = session.get(Employee, employee_id)
    if employee is None:
        raise NotFoundError("No such employee.", code="employee_not_found")
    if not employee.active:
        raise ValidationError(
            "Operational inputs cannot be recorded against a deactivated employee.",
            code="employee_inactive",
        )
    return employee


# --------------------------------------------------------------------------
# Views
# --------------------------------------------------------------------------


@bp.get("/summary")
@require_roles(*READ_ROLES, RoleCode.SYSTEM_ADMINISTRATOR)
def summary():
    session = db_session()
    year, month = _required_period()
    return jsonify(period_readiness(session, year, month)), 200


@bp.get("/readiness")
@require_roles(*READ_ROLES, RoleCode.SYSTEM_ADMINISTRATOR)
def readiness():
    """FR3 gate. Payroll may not proceed while anything is still in flight."""
    session = db_session()
    year, month = _required_period()
    return jsonify(period_readiness(session, year, month)), 200


@bp.get("/<kind>")
@require_roles(*READ_ROLES, RoleCode.SYSTEM_ADMINISTRATOR)
def list_records(kind: str):
    entry = resolve_kind(kind)
    session = db_session()
    year, month = _required_period()
    status = _status_param()
    limit = _int_param("limit", DEFAULT_PAGE_SIZE, minimum=1, maximum=MAX_PAGE_SIZE)
    offset = _int_param("offset", 0, minimum=0, maximum=1_000_000)

    conditions = [
        entry.model.period_year == year,
        entry.model.period_month == month,
    ]
    if status is not None:
        conditions.append(entry.model.status == status)
    employee_id = request.args.get("employee_id")
    if employee_id:
        conditions.append(entry.model.employee_id == _int_param(
            "employee_id", 0, minimum=0, maximum=2_147_483_647
        ))

    total = session.execute(
        select(func.count()).select_from(entry.model).where(*conditions)
    ).scalar_one()
    rows = (
        session.execute(
            select(entry.model)
            .where(*conditions)
            .order_by(entry.model.id)
            .limit(limit)
            .offset(offset)
        )
        .scalars()
        .all()
    )
    employees = _employees_for(session, rows)
    return (
        jsonify(
            {
                "kind": entry.kind,
                "period_year": year,
                "period_month": month,
                "total": int(total),
                "limit": limit,
                "offset": offset,
                "items": [
                    serialise(entry, row, employees.get(row.employee_id))
                    for row in rows
                ],
            }
        ),
        200,
    )


@bp.get("/<kind>/<int:record_id>")
@require_roles(*READ_ROLES, RoleCode.SYSTEM_ADMINISTRATOR)
def get_record(kind: str, record_id: int):
    entry = resolve_kind(kind)
    session = db_session()
    return jsonify(_with_employee(session, entry, _load(session, entry, record_id))), 200


@bp.post("/<kind>")
@require_roles(*MAKER_ROLES)
def create_record(kind: str):
    entry = resolve_kind(kind)
    session = db_session()
    body = parse_body(entry.create_schema)
    payload = body.model_dump()

    _require_employee(session, payload["employee_id"])

    if entry.one_per_employee_period:
        clash = session.execute(
            select(entry.model.id).where(
                entry.model.employee_id == payload["employee_id"],
                entry.model.period_year == payload["period_year"],
                entry.model.period_month == payload["period_month"],
            )
        ).scalar_one_or_none()
        if clash is not None:
            raise ConflictError(
                f"An {entry.kind} record already exists for this employee and period.",
                code="record_exists",
                details={"record_id": clash},
            )

    row = entry.model(
        **{
            field: _coerce(entry, field, payload.get(field))
            for field in entry.create_fields
        }
    )
    row.status = InputStatus.DRAFT.value
    row.submitted_by_user_id = current_user().id
    session.add(row)
    session.flush()

    audit.record(
        session,
        action=f"operational.{entry.kind}.created",
        entity_type=f"operational.{entry.kind}",
        entity_id=row.id,
        detail=_audit_detail(entry, row),
    )
    return jsonify(_with_employee(session, entry, row)), 201


@bp.patch("/<kind>/<int:record_id>")
@require_roles(*MAKER_ROLES)
def update_record(kind: str, record_id: int):
    entry = resolve_kind(kind)
    session = db_session()
    row = _load(session, entry, record_id)

    # A submitted item belongs to the HR Manager's queue; a rejected one comes
    # back to the Maker for correction, which is what returns it to draft.
    if row.status == InputStatus.REJECTED.value:
        row.status = InputStatus.DRAFT.value
        row.decided_at = None
        row.decided_by_user_id = None
    if row.status != InputStatus.DRAFT.value:
        raise ConflictError(
            "Only a draft record can be edited.",
            code="record_not_editable",
            details={"status": row.status},
        )

    body = parse_body(entry.update_schema)
    changed = body.model_dump(exclude_unset=True)
    for field, value in changed.items():
        if field not in entry.editable_fields:
            raise ValidationError(
                f"{field} cannot be changed after creation.",
                code="field_not_editable",
            )
        setattr(row, field, _coerce(entry, field, value))
    session.flush()

    audit.record(
        session,
        action=f"operational.{entry.kind}.updated",
        entity_type=f"operational.{entry.kind}",
        entity_id=row.id,
        detail=_audit_detail(entry, row, fields=sorted(changed)),
    )
    return jsonify(_with_employee(session, entry, row)), 200


@bp.post("/<kind>/<int:record_id>/submit")
@require_roles(*MAKER_ROLES)
def submit_record(kind: str, record_id: int):
    entry = resolve_kind(kind)
    session = db_session()
    row = _load(session, entry, record_id)

    if row.status not in {InputStatus.DRAFT.value, InputStatus.REJECTED.value}:
        raise ConflictError(
            "Only a draft or rejected record can be submitted.",
            code="illegal_transition",
            details={"status": row.status},
        )

    row.status = InputStatus.SUBMITTED.value
    row.submitted_at = utcnow()
    row.submitted_by_user_id = current_user().id
    row.decided_at = None
    row.decided_by_user_id = None
    session.flush()

    audit.record(
        session,
        action=f"operational.{entry.kind}.submitted",
        entity_type=f"operational.{entry.kind}",
        entity_id=row.id,
        detail=_audit_detail(entry, row),
    )
    return jsonify(_with_employee(session, entry, row)), 200


def _decide(kind: str, record_id: int, *, approve: bool):
    entry = resolve_kind(kind)
    session = db_session()
    row = _load(session, entry, record_id)
    body = parse_body(DecisionBody, required=not approve)
    comment = (body.manager_comment or "").strip()

    if row.status != InputStatus.SUBMITTED.value:
        raise ConflictError(
            "Only a submitted record can be approved or rejected.",
            code="illegal_transition",
            details={"status": row.status},
        )
    if not approve and not comment:
        raise ValidationError(
            "A rejection must explain what the HR Maker has to correct.",
            code="comment_required",
        )

    actor = current_user()
    # The submitter and the decider must be different people. The seed data
    # gives them different accounts; this makes it a rule rather than a habit.
    if row.submitted_by_user_id == actor.id:
        raise ConflictError(
            "The approver must be a different user from the submitter.",
            code="segregation_of_duties",
        )

    row.status = (
        InputStatus.APPROVED.value if approve else InputStatus.REJECTED.value
    )
    row.manager_comment = comment or None
    row.decided_at = utcnow()
    row.decided_by_user_id = actor.id
    session.flush()

    audit.record(
        session,
        action=f"operational.{entry.kind}.{'approved' if approve else 'rejected'}",
        entity_type=f"operational.{entry.kind}",
        entity_id=row.id,
        detail=_audit_detail(entry, row, has_comment=bool(comment)),
    )
    return jsonify(_with_employee(session, entry, row)), 200


@bp.post("/<kind>/<int:record_id>/approve")
@require_roles(*DECIDER_ROLES)
def approve_record(kind: str, record_id: int):
    return _decide(kind, record_id, approve=True)


@bp.post("/<kind>/<int:record_id>/reject")
@require_roles(*DECIDER_ROLES)
def reject_record(kind: str, record_id: int):
    return _decide(kind, record_id, approve=False)
