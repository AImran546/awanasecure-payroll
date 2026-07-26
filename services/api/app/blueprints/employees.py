"""Employee master data (FR2).

An employee record deliberately has no salary column and this blueprint has no
code path that could create one: ``schemas.reject_salary_fields`` refuses a
request whose body carries a salary-shaped key before pydantic ever binds it,
and the pydantic models forbid unknown keys on top of that. A salary figure
belongs in the HR browser and, after encryption, in
``payroll_line.packed_components_ct``.

The bank account identifier is the one sensitive field this service does store.
It is sealed with AES-256-GCM under a context string bound to the employee
number, so a blob lifted from one row cannot be opened as another row's. Only
the last four digits are kept in the clear, which is all the UI needs to show
that the right account is on file. Revealing the full number is a distinct,
step-up-protected, audited act.
"""

from __future__ import annotations

from datetime import date, datetime
from typing import Any

from flask import Blueprint, current_app, jsonify, request
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app import audit
from app.extensions import db_session
from app.models import Employee, RoleCode, utcnow
from app.schemas import EmployeeCreate, EmployeeDeactivate, EmployeeUpdate, parse_body
from app.security import consume_step_up, current_user, require_roles
from awana_common.errors import ConflictError, NotFoundError, ValidationError

bp = Blueprint("employees", __name__, url_prefix="/api/v1/employees")

READ_ROLES = (
    RoleCode.HR_MAKER,
    RoleCode.HR_CHECKER,
    RoleCode.HR_MANAGER,
    RoleCode.SYSTEM_ADMINISTRATOR,
)

STEP_UP_ACTION_REVEAL = "employee.reveal_bank_account"

DEFAULT_PAGE_SIZE = 25
MAX_PAGE_SIZE = 200


def bank_context(employee_no: str) -> str:
    """Associated data for the sealed bank account.

    Because it is bound to the employee number, ``employee_no`` is immutable
    once a record exists (see ``schemas.EmployeeUpdate``); rewriting it would
    orphan the ciphertext.
    """
    return f"employee-bank/{employee_no}"


def _iso(value: datetime | date | None) -> str | None:
    return value.isoformat() if value is not None else None


def _masked_account(employee: Employee) -> str | None:
    if not employee.bank_account_last4:
        return None
    return f"****{employee.bank_account_last4}"


def serialise(employee: Employee) -> dict[str, Any]:
    """The employee shape every endpoint here returns. Never a salary figure."""
    return {
        "id": employee.id,
        "employee_no": employee.employee_no,
        "name": employee.name,
        "ic_number": employee.ic_number,
        "position": employee.position,
        "department": employee.department,
        "email": employee.email,
        "date_joined": _iso(employee.date_joined),
        "bank_name": employee.bank_name,
        "bank_account_masked": _masked_account(employee),
        "has_bank_account": employee.bank_account_ct is not None,
        "hrdf_applicable": employee.hrdf_applicable,
        "active": employee.active,
        "deactivated_at": _iso(employee.deactivated_at),
        "created_at": _iso(employee.created_at),
        "updated_at": _iso(employee.updated_at),
        "version_id": employee.version_id,
    }


def load_employee(session: Session, employee_id: int) -> Employee:
    employee = session.get(Employee, employee_id)
    if employee is None:
        raise NotFoundError("No such employee.", code="employee_not_found")
    return employee


def _bool_param(name: str) -> bool | None:
    raw = (request.args.get(name) or "").strip().lower()
    if raw == "":
        return None
    if raw in {"1", "true", "yes"}:
        return True
    if raw in {"0", "false", "no"}:
        return False
    if raw == "all":
        return None
    raise ValidationError(
        f"{name} must be true, false or all.", code="invalid_query_parameter"
    )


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


def _seal_bank_account(number: str, employee_no: str) -> tuple[bytes, str]:
    cipher = current_app.extensions["field_cipher"]
    sealed = cipher.seal(number.encode("utf-8"), context=bank_context(employee_no))
    return sealed, number[-4:]


# --------------------------------------------------------------------------
# Collection
# --------------------------------------------------------------------------


@bp.get("")
@bp.get("/")
@require_roles(*READ_ROLES)
def list_employees():
    session = db_session()

    query = select(Employee)
    filters: dict[str, Any] = {}

    active = _bool_param("active")
    if active is not None:
        query = query.where(Employee.active.is_(active))
        filters["active"] = active

    department = (request.args.get("department") or "").strip()
    if department:
        query = query.where(func.lower(Employee.department) == department.lower())
        filters["department"] = department

    search = (request.args.get("search") or "").strip()
    if search:
        pattern = f"%{search.lower()}%"
        query = query.where(
            or_(
                func.lower(Employee.name).like(pattern),
                func.lower(Employee.employee_no).like(pattern),
                func.lower(Employee.position).like(pattern),
            )
        )
        filters["search"] = search

    total = session.execute(
        select(func.count()).select_from(query.subquery())
    ).scalar_one()

    page = _int_param("page", 1, minimum=1, maximum=100000)
    per_page = _int_param(
        "per_page", DEFAULT_PAGE_SIZE, minimum=1, maximum=MAX_PAGE_SIZE
    )

    rows = (
        session.execute(
            query.order_by(Employee.employee_no.asc())
            .offset((page - 1) * per_page)
            .limit(per_page)
        )
        .scalars()
        .all()
    )

    return jsonify(
        {
            "items": [serialise(employee) for employee in rows],
            "page": page,
            "per_page": per_page,
            "total": total,
            "pages": (total + per_page - 1) // per_page if per_page else 0,
            "filters": filters,
        }
    )


@bp.post("")
@bp.post("/")
@require_roles(RoleCode.HR_MAKER)
def create_employee():
    session = db_session()
    actor = current_user()

    data = parse_body(EmployeeCreate)

    clash = session.execute(
        select(Employee).where(
            or_(
                Employee.employee_no == data.employee_no,
                Employee.ic_number == data.ic_number,
            )
        )
    ).scalar_one_or_none()
    if clash is not None:
        field = (
            "employee_no" if clash.employee_no == data.employee_no else "ic_number"
        )
        raise ConflictError(
            "An employee with that identifier already exists.",
            code="employee_exists",
            details={"field": field},
        )

    employee = Employee(
        employee_no=data.employee_no,
        name=data.name,
        ic_number=data.ic_number,
        position=data.position,
        department=data.department,
        email=data.email,
        date_joined=data.date_joined,
        bank_name=data.bank_name,
        hrdf_applicable=data.hrdf_applicable,
        active=True,
        created_by_user_id=actor.id,
    )
    if data.bank_account_number:
        employee.bank_account_ct, employee.bank_account_last4 = _seal_bank_account(
            data.bank_account_number, data.employee_no
        )

    session.add(employee)
    session.flush()

    audit.record(
        session,
        action="employee.created",
        entity_type="employee",
        entity_id=employee.id,
        detail={
            "employee_no": employee.employee_no,
            "department": employee.department,
            "position": employee.position,
            "bank_account_stored": employee.bank_account_ct is not None,
        },
    )
    return jsonify(serialise(employee)), 201


# --------------------------------------------------------------------------
# Single record
# --------------------------------------------------------------------------


@bp.get("/<int:employee_id>")
@require_roles(*READ_ROLES)
def get_employee(employee_id: int):
    return jsonify(serialise(load_employee(db_session(), employee_id)))


@bp.patch("/<int:employee_id>")
@require_roles(RoleCode.HR_MAKER)
def update_employee(employee_id: int):
    session = db_session()
    employee = load_employee(session, employee_id)

    data = parse_body(EmployeeUpdate)

    if data.version_id != employee.version_id:
        raise ConflictError(
            "Someone else changed this employee. Reload and try again.",
            code="concurrent_modification",
            details={"expected_version": employee.version_id},
        )

    changes = data.model_dump(exclude_unset=True)
    changes.pop("version_id", None)
    account_number = changes.pop("bank_account_number", None)

    changed: list[str] = []
    for field, value in changes.items():
        if getattr(employee, field) != value:
            setattr(employee, field, value)
            changed.append(field)

    if "bank_account_number" in data.model_fields_set:
        if account_number:
            employee.bank_account_ct, employee.bank_account_last4 = _seal_bank_account(
                account_number, employee.employee_no
            )
        else:
            employee.bank_account_ct = None
            employee.bank_account_last4 = None
        changed.append("bank_account_number")

    if not changed:
        return jsonify(serialise(employee))

    employee.updated_at = utcnow()
    session.flush()

    audit.record(
        session,
        action="employee.updated",
        entity_type="employee",
        entity_id=employee.id,
        detail={
            "employee_no": employee.employee_no,
            # Field names only: the values themselves are the caller's business.
            "changed_fields": sorted(changed),
            "version_id": employee.version_id,
        },
    )
    return jsonify(serialise(employee))


@bp.post("/<int:employee_id>/deactivate")
@require_roles(RoleCode.HR_MAKER)
def deactivate_employee(employee_id: int):
    """Soft delete. Historical payroll lines reference this row and stay valid."""
    session = db_session()
    employee = load_employee(session, employee_id)

    data = parse_body(EmployeeDeactivate, required=False)

    if not employee.active:
        raise ConflictError(
            "This employee is already deactivated.", code="already_inactive"
        )

    employee.active = False
    employee.deactivated_at = utcnow()
    employee.updated_at = employee.deactivated_at
    session.flush()

    audit.record(
        session,
        action="employee.deactivated",
        entity_type="employee",
        entity_id=employee.id,
        detail={"employee_no": employee.employee_no, "reason": data.reason},
    )
    return jsonify(serialise(employee))


@bp.post("/<int:employee_id>/activate")
@require_roles(RoleCode.HR_MAKER)
def activate_employee(employee_id: int):
    session = db_session()
    employee = load_employee(session, employee_id)

    if employee.active:
        raise ConflictError("This employee is already active.", code="already_active")

    employee.active = True
    employee.deactivated_at = None
    employee.updated_at = utcnow()
    session.flush()

    audit.record(
        session,
        action="employee.activated",
        entity_type="employee",
        entity_id=employee.id,
        detail={"employee_no": employee.employee_no},
    )
    return jsonify(serialise(employee))


# --------------------------------------------------------------------------
# Bank account
# --------------------------------------------------------------------------


@bp.get("/<int:employee_id>/bank-account")
@require_roles(*READ_ROLES)
def bank_account(employee_id: int):
    """Masked by default. ``?reveal=1`` needs a fresh step-up and is audited.

    The nonce travels as a query parameter rather than a custom header because
    the CORS policy in ``factory.create_app`` allows a fixed header list; a
    step-up nonce is a single-use, short-lived capability rather than personal
    data, and it is consumed the moment it is presented.
    """
    session = db_session()
    actor = current_user()
    employee = load_employee(session, employee_id)

    reveal = (request.args.get("reveal") or "").strip().lower() in {"1", "true", "yes"}
    body = {
        "employee_id": employee.id,
        "employee_no": employee.employee_no,
        "bank_name": employee.bank_name,
        "has_bank_account": employee.bank_account_ct is not None,
        "bank_account_masked": _masked_account(employee),
        "revealed": False,
    }

    if not reveal:
        return jsonify(body)

    if employee.bank_account_ct is None:
        raise NotFoundError(
            "No bank account is on file for this employee.",
            code="bank_account_absent",
        )

    consume_step_up(
        session,
        nonce=(request.args.get("step_up_nonce") or "").strip(),
        user=actor,
        action=STEP_UP_ACTION_REVEAL,
    )

    cipher = current_app.extensions["field_cipher"]
    number = cipher.open(
        employee.bank_account_ct, context=bank_context(employee.employee_no)
    ).decode("utf-8")

    audit.record(
        session,
        action="employee.bank_account_revealed",
        entity_type="employee",
        entity_id=employee.id,
        detail={
            "employee_no": employee.employee_no,
            "last4": employee.bank_account_last4,
            "reason": (request.args.get("reason") or "").strip()[:500] or None,
        },
    )

    body["revealed"] = True
    body["bank_account_number"] = number
    return jsonify(body)
