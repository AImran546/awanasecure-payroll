"""Synthetic payroll data generation for tests and benchmarks.

Deterministic for a given (seed, size) so a benchmark run is comparable with the
one before it, and so a failing accuracy assertion can be reproduced exactly.

Nothing here is real. The figures are drawn from plausible Malaysian SME ranges
and are never written to the application database in plaintext -- they exist in
this process only long enough to be encrypted, exactly as they would in an HR
browser.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from decimal import Decimal

from awana_common.payroll import PayrollCalculation, PayrollInput, calculate_payroll

#: Basic-salary bands that exercise the EPF Third Schedule boundaries: the
#: RM20-step band below RM5,000, the RM100-step band up to RM20,000, and the
#: flat-percentage band above it.
SALARY_BANDS = (
    (Decimal("1700"), Decimal("2999")),
    (Decimal("3000"), Decimal("4999")),
    (Decimal("5000"), Decimal("9999")),
    (Decimal("10000"), Decimal("20000")),
)


@dataclass(frozen=True)
class SyntheticEmployee:
    employee_id: int
    employee_no: str
    name: str


def _money(rng: random.Random, low: Decimal, high: Decimal, step: str = "0.01") -> Decimal:
    span = int((high - low) / Decimal(step))
    return (low + Decimal(rng.randrange(span + 1)) * Decimal(step)).quantize(
        Decimal("0.01")
    )


def build_inputs(
    employees: list[SyntheticEmployee],
    *,
    seed: int = 20260710,
    include_edge_cases: bool = True,
) -> list[PayrollInput]:
    """One PayrollInput per employee, with deliberate boundary cases."""
    rng = random.Random(seed)
    rows: list[PayrollInput] = []

    for index, employee in enumerate(employees):
        low, high = SALARY_BANDS[index % len(SALARY_BANDS)]
        basic = _money(rng, low, high)

        row = PayrollInput(
            employee_id=employee.employee_id,
            employee_no=employee.employee_no,
            employee_name=employee.name,
            basic=basic,
            allowance=_money(rng, Decimal("0"), Decimal("900")),
            bonus=_money(rng, Decimal("0"), Decimal("2500")) if index % 5 == 0 else Decimal("0"),
            claim=_money(rng, Decimal("0"), Decimal("620")) if index % 4 == 1 else Decimal("0"),
            overtime_hours_1_5=Decimal(str(round(rng.uniform(0, 12), 2))) if index % 3 == 0 else Decimal("0"),
            overtime_hours_2_0=Decimal(str(round(rng.uniform(0, 6), 2))) if index % 7 == 2 else Decimal("0"),
            overtime_hours_3_0=Decimal(str(round(rng.uniform(0, 3), 2))) if index % 11 == 5 else Decimal("0"),
            unpaid_leave_days=Decimal("1") if index % 12 == 2 else Decimal("0"),
            pcb_mode="manual" if index % 9 == 4 else "estimate",
            manual_pcb=_money(rng, Decimal("0"), Decimal("450")) if index % 9 == 4 else Decimal("0"),
            zakat=_money(rng, Decimal("0"), Decimal("180")) if index % 6 == 3 else Decimal("0"),
            other_deduction=_money(rng, Decimal("0"), Decimal("120")) if index % 8 == 7 else Decimal("0"),
            hrdf_applicable=index % 7 != 0,
        )
        rows.append(row)

    if include_edge_cases and rows:
        # An employee right at the SOCSO/EIS RM6,000 ceiling.
        rows[0] = _replace(rows[0], basic=Decimal("6000.00"), allowance=Decimal("0"))
        if len(rows) > 1:
            # An employee below the EPF RM10 floor, where contributions are nil.
            rows[1] = _replace(
                rows[1],
                basic=Decimal("10.00"),
                allowance=Decimal("0"),
                bonus=Decimal("0"),
                claim=Decimal("0"),
                overtime_hours_1_5=Decimal("0"),
                overtime_hours_2_0=Decimal("0"),
                overtime_hours_3_0=Decimal("0"),
                zakat=Decimal("0"),
                other_deduction=Decimal("0"),
                pcb_mode="estimate",
            )
        if len(rows) > 2:
            # Exactly on the RM5,000 EPF band change.
            rows[2] = _replace(rows[2], basic=Decimal("5000.00"))
        if len(rows) > 3:
            # Maximum unpaid leave, which drives the deduction to the full month.
            rows[3] = _replace(rows[3], unpaid_leave_days=Decimal("26"))
    return rows


def _replace(row: PayrollInput, **changes) -> PayrollInput:
    data = row.__dict__.copy()
    data.update(changes)
    return PayrollInput(**data)


def synthetic_employees(count: int, *, start_id: int = 1) -> list[SyntheticEmployee]:
    return [
        SyntheticEmployee(
            employee_id=start_id + index,
            employee_no=f"MAS-{4001 + index:04d}",
            name=f"Synthetic Employee {index + 1:03d}",
        )
        for index in range(count)
    ]


def baseline(rows: list[PayrollInput]) -> list[PayrollCalculation]:
    return [calculate_payroll(row) for row in rows]


def control_total(calculations: list[PayrollCalculation]) -> Decimal:
    total = Decimal("0.00")
    for row in calculations:
        total += row.net_pay
    return total
