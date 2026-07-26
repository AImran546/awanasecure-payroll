"""Payslip, register, statutory and payment structures.

Everything here runs *after* an authorised decryption, inside the boundary, so
plaintext figures are correct in this module and only in this module's output.

Two rules shape the code:

  * a decrypted CKKS slot is a float carrying a few units of approximation
    error, so every value is quantised to sen once, here, and nothing
    downstream sees a float again;
  * money leaves as a decimal string. ``Decimal`` in, ``str`` out, no ``float``
    anywhere near a boundary (build contract, section 10).

Derived figures come from ``awana_common`` rather than being re-implemented:
the same weights that the homomorphic circuit applied to the ciphertext are the
ones applied here to its plaintext, which is what makes the payslip and the
encrypted computation two views of one calculation.
"""

from __future__ import annotations

from datetime import date
from decimal import Decimal
from typing import Any, Iterable, Mapping, Sequence

from app.models import COMPONENT_COLUMNS, BankPayslip
from awana_common.payroll import CALCULATION_BASIS, RULESET_VERSION, money
from awana_common.slots import (
    EARNING_SLOTS,
    EMPLOYEE_DEDUCTION_SLOTS,
    EMPLOYER_SLOTS,
    SLOT_ORDER,
    employee_deductions_from_components,
    employer_contributions_from_components,
    gross_pay_from_components,
    net_pay_from_components,
)

MONTH_NAMES = (
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
)


def _money(value: Decimal | float | int | str) -> Decimal:
    # A slot holding zero decrypts as something like -3e-13, which quantises to
    # Decimal("-0.00"); adding zero turns that back into a plain 0.00.
    return money(value) + Decimal("0.00")


def _str(value: Decimal) -> str:
    return f"{value:f}"


def period_label(year: int, month: int) -> str:
    name = MONTH_NAMES[month - 1] if 1 <= month <= 12 else str(month)
    return f"{name} {year}"


def mask_account(last4: str | None) -> str:
    """Only the last four digits ever reach this service, so this is honest."""
    return f"****{last4}" if last4 else "****"


def derive(components: Mapping[str, Any]) -> dict[str, Decimal]:
    """Quantised components plus the figures derived from them."""
    values: dict[str, Decimal] = {
        name: _money(components.get(name, 0) or 0) for name in SLOT_ORDER
    }
    gross_pay = _money(gross_pay_from_components(values))
    total_deductions = _money(employee_deductions_from_components(values))
    net_pay = _money(net_pay_from_components(values))
    employer_contributions = _money(employer_contributions_from_components(values))

    values["gross_pay"] = gross_pay
    values["total_deductions"] = total_deductions
    values["net_pay"] = net_pay
    values["employer_contributions"] = employer_contributions
    values["employer_cost"] = _money(gross_pay + employer_contributions)
    return values


def build_payslip_row(
    *,
    batch_uid: str,
    period_year: int,
    period_month: int,
    key_version_uid: str,
    packing_version: str,
    employee_id: int,
    components: Mapping[str, Any],
    employee_no: str | None = None,
    employee_name: str | None = None,
    department: str | None = None,
    position: str | None = None,
    bank_name: str | None = None,
    bank_account_last4: str | None = None,
) -> BankPayslip:
    """Turns one decrypted 16-slot block into a persistable payslip."""
    values = derive(components)
    row = BankPayslip(
        batch_uid=batch_uid,
        employee_id=employee_id,
        employee_no=employee_no,
        employee_name=employee_name,
        department=department,
        position=position,
        period_year=period_year,
        period_month=period_month,
        key_version_uid=key_version_uid,
        packing_version=packing_version,
        bank_name=bank_name,
        bank_account_last4=bank_account_last4,
        gross_pay=values["gross_pay"],
        total_deductions=values["total_deductions"],
        net_pay=values["net_pay"],
        employer_contributions=values["employer_contributions"],
        employer_cost=values["employer_cost"],
    )
    for slot_name, column in COMPONENT_COLUMNS:
        setattr(row, column, values[slot_name])
    return row


def _component(row: BankPayslip, slot_name: str) -> Decimal:
    column = dict(COMPONENT_COLUMNS)[slot_name]
    return _money(getattr(row, column) or 0)


def payslip_document(row: BankPayslip) -> dict[str, Any]:
    earnings = {name: _str(_component(row, name)) for name in EARNING_SLOTS}
    deductions = {name: _str(_component(row, name)) for name in EMPLOYEE_DEDUCTION_SLOTS}
    employer = {name: _str(_component(row, name)) for name in EMPLOYER_SLOTS}
    return {
        "batch_uid": row.batch_uid,
        "employee_id": row.employee_id,
        "employee_no": row.employee_no,
        "employee_name": row.employee_name,
        "department": row.department,
        "position": row.position,
        "period": {
            "year": row.period_year,
            "month": row.period_month,
            "label": period_label(row.period_year, row.period_month),
        },
        "key_version_uid": row.key_version_uid,
        "packing_version": row.packing_version,
        "bank": {
            "name": row.bank_name,
            "account_masked": mask_account(row.bank_account_last4),
        },
        "earnings": earnings,
        "unpaid_leave_deduction": _str(_component(row, "unpaidLeaveDeduction")),
        "employee_deductions": deductions,
        "employer_contributions": employer,
        "totals": {
            "gross_pay": _str(_money(row.gross_pay or 0)),
            "total_deductions": _str(_money(row.total_deductions or 0)),
            "net_pay": _str(_money(row.net_pay or 0)),
            "employer_contributions": _str(_money(row.employer_contributions or 0)),
            "employer_cost": _str(_money(row.employer_cost or 0)),
        },
        "ruleset_version": RULESET_VERSION,
    }


def payslip_bundle(batch_uid: str, rows: Sequence[BankPayslip]) -> dict[str, Any]:
    return {
        "batch_uid": batch_uid,
        "employee_count": len(rows),
        "payslips": [payslip_document(row) for row in rows],
    }


REGISTER_COLUMNS = (
    "employee_no",
    "employee_name",
    "department",
    "basic",
    "allowance",
    "bonus",
    "overtime_pay",
    "claim",
    "unpaid_leave_deduction",
    "gross_pay",
    "employee_epf",
    "employee_socso",
    "employee_eis",
    "pcb",
    "zakat",
    "other_deduction",
    "total_deductions",
    "net_pay",
    "employer_contributions",
    "employer_cost",
)


def register_document(
    batch_uid: str, rows: Sequence[BankPayslip]
) -> dict[str, Any]:
    """The payroll register: one row per employee plus column totals."""
    numeric_columns = [
        column for column in REGISTER_COLUMNS if column not in
        {"employee_no", "employee_name", "department"}
    ]
    totals = {column: Decimal("0.00") for column in numeric_columns}

    table: list[dict[str, Any]] = []
    for row in rows:
        entry: dict[str, Any] = {
            "employee_id": row.employee_id,
            "employee_no": row.employee_no,
            "employee_name": row.employee_name,
            "department": row.department,
        }
        for column in numeric_columns:
            value = _money(getattr(row, column) or 0)
            totals[column] += value
            entry[column] = _str(value)
        table.append(entry)

    period = rows[0] if rows else None
    return {
        "batch_uid": batch_uid,
        "period": (
            {
                "year": period.period_year,
                "month": period.period_month,
                "label": period_label(period.period_year, period.period_month),
            }
            if period is not None
            else None
        ),
        "employee_count": len(rows),
        "columns": list(REGISTER_COLUMNS),
        "rows": table,
        "totals": {column: _str(_money(value)) for column, value in totals.items()},
        "csv": {
            "columns": list(REGISTER_COLUMNS),
            "rows": [
                [entry.get(column, "") or "" for column in REGISTER_COLUMNS]
                for entry in table
            ],
        },
        "ruleset_version": RULESET_VERSION,
    }


STATUTORY_COLUMNS = (
    "employee_no",
    "employee_name",
    "employee_epf",
    "employer_epf",
    "employee_socso",
    "employer_socso",
    "employee_eis",
    "employer_eis",
    "pcb",
    "zakat",
    "hrdf_levy",
)


def statutory_document(
    batch_uid: str, rows: Sequence[BankPayslip]
) -> dict[str, Any]:
    """EPF/SOCSO/EIS/PCB per employee, with the employer side alongside.

    The employer columns are what the monthly KWSP, PERKESO and LHDN
    submissions actually need, and they never appear on the employee's payslip
    totals because they are not a deduction from the employee.
    """
    numeric_columns = [
        column
        for column in STATUTORY_COLUMNS
        if column not in {"employee_no", "employee_name"}
    ]
    totals = {column: Decimal("0.00") for column in numeric_columns}

    employees: list[dict[str, Any]] = []
    for row in rows:
        entry: dict[str, Any] = {
            "employee_id": row.employee_id,
            "employee_no": row.employee_no,
            "employee_name": row.employee_name,
        }
        for column in numeric_columns:
            value = _money(getattr(row, column) or 0)
            totals[column] += value
            entry[column] = _str(value)
        entry["epf_total"] = _str(
            _money(_money(row.employee_epf or 0) + _money(row.employer_epf or 0))
        )
        entry["socso_total"] = _str(
            _money(_money(row.employee_socso or 0) + _money(row.employer_socso or 0))
        )
        entry["eis_total"] = _str(
            _money(_money(row.employee_eis or 0) + _money(row.employer_eis or 0))
        )
        employees.append(entry)

    period = rows[0] if rows else None
    employer_total = _money(
        totals["employer_epf"]
        + totals["employer_socso"]
        + totals["employer_eis"]
        + totals["hrdf_levy"]
    )
    return {
        "batch_uid": batch_uid,
        "period": (
            {
                "year": period.period_year,
                "month": period.period_month,
                "label": period_label(period.period_year, period.period_month),
            }
            if period is not None
            else None
        ),
        "employee_count": len(rows),
        "employees": employees,
        "totals": {column: _str(_money(value)) for column, value in totals.items()},
        "employer_contributions_total": _str(employer_total),
        "calculation_basis": dict(CALCULATION_BASIS),
        "ruleset_version": RULESET_VERSION,
        "csv": {
            "columns": list(STATUTORY_COLUMNS),
            "rows": [
                [entry.get(column, "") or "" for column in STATUTORY_COLUMNS]
                for entry in employees
            ],
        },
    }


def payment_instruction(
    *,
    batch_uid: str,
    rows: Iterable[BankPayslip],
    currency: str,
    originator: str,
    value_date: date,
    authorised_by: str | None = None,
) -> dict[str, Any]:
    """The credit file handed to the bank: masked accounts and net pay only.

    The bank is outside the company trust boundary and Table 4.1 grants
    ``bank_admin`` the payment instruction and nothing else, so no gross figure,
    deduction or employer contribution appears here.
    """
    lines: list[dict[str, str]] = []
    total = Decimal("0.00")
    for row in rows:
        amount = _money(row.net_pay or 0)
        total += amount
        lines.append(
            {
                "employee_ref": row.employee_no or str(row.employee_id),
                "beneficiary_name": row.employee_name or "",
                "bank_name": row.bank_name or "",
                "account_masked": mask_account(row.bank_account_last4),
                "amount": _str(amount),
            }
        )
    return {
        "batch_reference": batch_uid,
        "originator": originator,
        "currency": currency,
        "value_date": value_date.isoformat(),
        "line_count": len(lines),
        "total_amount": _str(_money(total)),
        "authorised_by": authorised_by,
        "lines": lines,
    }
