"""Reporting endpoints (FR11).

Two kinds of report live here and they are not the same kind of thing.

The metadata reports are assembled from the application database, which by
construction holds no salary figure. The payslip, register and statutory
reports are produced inside the Finance Decryption Service and are *forwarded*:
this process holds them for the lifetime of one response and writes them
nowhere. Nothing proxied through this module is persisted, cached or logged.

Report section 4.4.5 makes payslip delivery conditional on a successful
payment, so a batch that is merely `decrypted` reports itself as not yet
deliverable and the document body is withheld.
"""

from __future__ import annotations

from typing import Any

from flask import Blueprint, jsonify, request
from sqlalchemy import func, select

from app import audit, clients
from app.extensions import db_session
from app.models import BatchStatus, PayrollBatch, RoleCode
from app.security import require_roles
from app.services import batch_service as svc
from awana_common.errors import WorkflowError

bp = Blueprint("reports", __name__, url_prefix="/api/v1/reports")

#: Table 4.1 gives plaintext output to the Finance Approver alone. The
#: administrator is deliberately absent: "sees plaintext: no" is a property of
#: the role, not a courtesy that elevated privilege overrides.
_OUTPUT_ROLES = (RoleCode.FINANCE_APPROVER,)

_PAYMENT_ROLES = (*svc.FINANCE_ROLES, RoleCode.SYSTEM_ADMINISTRATOR)


def _gate(batch_uid: str) -> tuple[PayrollBatch, bool]:
    """Loads a batch that has reached the decryption boundary.

    Returns the batch and whether its output may actually be handed over.
    """
    session = db_session()
    batch = svc.load_batch(session, batch_uid)
    if batch.status not in svc.REPORTABLE_STATUSES:
        raise WorkflowError(
            "This report is available only after the batch has been decrypted "
            "inside the Finance Decryption Service.",
            code="report_not_available",
            details={
                "status": batch.status,
                "required": sorted(svc.REPORTABLE_STATUSES),
            },
        )
    return batch, batch.status == BatchStatus.PAID.value


def _envelope(batch: PayrollBatch, deliverable: bool) -> dict[str, Any]:
    return {
        "batch_uid": batch.batch_uid,
        "period": {"year": int(batch.period_year), "month": int(batch.period_month)},
        "status": batch.status,
        "employee_count": batch.employee_count,
        "deliverable": deliverable,
        "paid_at": svc.iso(batch.paid_at),
        "decrypted_at": svc.iso(batch.decrypted_at),
    }


def _withheld(batch: PayrollBatch) -> dict[str, Any]:
    return {
        **_envelope(batch, False),
        "reason": "awaiting_payment",
        "message": (
            "This batch has been decrypted but not yet paid. Payslips and "
            "payroll output are released to recipients only after the payment "
            "instruction has been accepted."
        ),
    }


def _record_delivery(batch: PayrollBatch, report: str) -> None:
    """Journals that authorised plaintext output left the boundary.

    A read is not a state change, but this particular read is the moment
    payroll figures reach a person, so it belongs in the same tamper-evident
    chain as the approvals that permitted it.
    """
    audit.record(
        db_session(),
        action=f"report.{report}_delivered",
        entity_type="payroll_batch",
        entity_id=batch.batch_uid,
        batch_id=batch.id,
        detail={"report": report, "employee_count": batch.employee_count},
    )


# --------------------------------------------------------------------------
# Metadata reports, served from the application database
# --------------------------------------------------------------------------


@bp.get("/batch-status")
@require_roles(*svc.BATCH_VIEWER_ROLES)
def batch_status():
    session = db_session()
    query = select(PayrollBatch).order_by(
        PayrollBatch.period_year.desc(),
        PayrollBatch.period_month.desc(),
        PayrollBatch.id.desc(),
    )
    counts_query = select(PayrollBatch.status, func.count()).group_by(PayrollBatch.status)

    year = svc.query_int("year", minimum=2000, maximum=2999)
    month = svc.query_int("month", minimum=1, maximum=12)
    if year is not None:
        query = query.where(PayrollBatch.period_year == year)
        counts_query = counts_query.where(PayrollBatch.period_year == year)
    if month is not None:
        query = query.where(PayrollBatch.period_month == month)
        counts_query = counts_query.where(PayrollBatch.period_month == month)

    limit = svc.query_int("limit", minimum=1, maximum=200) or 100
    batches = session.execute(query.limit(limit)).unique().scalars().all()
    counts = {status: count for status, count in session.execute(counts_query).all()}

    return jsonify(
        {
            "generated_at": svc.iso(svc.utcnow()),
            "filter": {"year": year, "month": month},
            "by_status": {item.value: counts.get(item.value, 0) for item in BatchStatus},
            "total": sum(counts.values()),
            "batches": [svc.batch_brief(batch) for batch in batches],
        }
    )


@bp.get("/batches/<batch_uid>/summary")
@require_roles(*svc.BATCH_VIEWER_ROLES)
def batch_summary(batch_uid: str):
    session = db_session()
    batch = svc.load_batch(session, batch_uid)
    verification = svc.verify_batch_signature(
        session, batch, "hr_verification", strict=False
    )
    summary = svc.batch_summary(session, batch, audience="finance")
    summary["signature_verification"] = verification
    summary["payments"] = svc.payment_rows(session, batch.id)
    return jsonify({"batch": summary})


@bp.get("/payments")
@require_roles(*_PAYMENT_ROLES)
def payments():
    session = db_session()
    rows = svc.payment_rows(session)

    status = (request.args.get("status") or "").strip()
    if status:
        rows = [row for row in rows if row["status"] == status]

    return jsonify({"payments": rows, "count": len(rows)})


# --------------------------------------------------------------------------
# Forwarded reports, produced inside the decryption boundary
# --------------------------------------------------------------------------


@bp.get("/batches/<batch_uid>/payslips")
@require_roles(*_OUTPUT_ROLES)
def payslips(batch_uid: str):
    batch, deliverable = _gate(batch_uid)
    if not deliverable:
        return jsonify(_withheld(batch))

    payload = clients.decryption_service().payslips(batch.batch_uid)
    _record_delivery(batch, "payslips")
    return jsonify({**_envelope(batch, True), "payslips": payload})


@bp.get("/batches/<batch_uid>/payroll-register")
@require_roles(*_OUTPUT_ROLES)
def payroll_register(batch_uid: str):
    """The register is the payslip dataset in ledger form.

    Contract section 8 gives the decryption service one per-employee endpoint,
    ``/v1/batches/<uid>/payslips``; the register is that same authorised output
    presented as a register rather than a second decryption. Forwarding it
    unchanged keeps the API from re-deriving figures it is not allowed to hold.
    """
    batch, deliverable = _gate(batch_uid)
    if not deliverable:
        return jsonify(_withheld(batch))

    payload = clients.decryption_service().payslips(batch.batch_uid)
    _record_delivery(batch, "payroll_register")
    return jsonify(
        {
            **_envelope(batch, True),
            "signed_control_total": svc.money(batch.signed_control_total),
            "register": payload,
        }
    )


@bp.get("/batches/<batch_uid>/statutory")
@require_roles(*_OUTPUT_ROLES)
def statutory(batch_uid: str):
    """EPF, SOCSO, EIS and PCB submission export."""
    batch, deliverable = _gate(batch_uid)
    if not deliverable:
        return jsonify(_withheld(batch))

    payload = clients.decryption_service().statutory(batch.batch_uid)
    _record_delivery(batch, "statutory")
    return jsonify({**_envelope(batch, True), "statutory": payload})
