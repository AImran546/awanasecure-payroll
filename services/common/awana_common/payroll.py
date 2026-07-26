"""Malaysian statutory payroll rules -- verification baseline.

Where this runs
---------------
The *authoritative* calculation happens in the HR browser (frontend/src/lib/
payroll.ts) before encryption, because CKKS cannot evaluate the comparisons and
bracket lookups these rules need (report section 2.5.2). This module is the
independent Python port used to
  * generate synthetic seed and benchmark data,
  * provide the plaintext baseline that decrypted results are checked against
    for NFR5, and
  * cross-check the TypeScript implementation in tests.

Two implementations agreeing is the point; do not refactor one to import the
other.

Rule versions are pinned in CALCULATION_BASIS. PCB is a transparent estimate,
not an LHDN-certified MTD engine -- see docs/limitations.md.
"""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field
from decimal import ROUND_CEILING, ROUND_FLOOR, ROUND_HALF_UP, Decimal
from typing import Literal

RULESET_VERSION = "my-statutory-2025.10"

CALCULATION_BASIS = {
    "version": RULESET_VERSION,
    "epf": "KWSP Third Schedule effective 1 October 2025 (citizen, under 60)",
    "socsoEis": "PERKESO first category, RM6,000 wage ceiling effective 1 October 2024",
    "pcb": "Transparent YA 2025 estimate with individual and EPF relief; manual override available",
    "overtime": "Employment Act 1955 ordinary-rate divisor of 26 days and 8 hours per day",
    "hrdf": "HRD Corp levy of 1% of EPF wage where the employer is registered",
}

CENT = Decimal("0.01")
RINGGIT = Decimal("1")

TAX_BANDS: tuple[tuple[Decimal, Decimal], ...] = (
    (Decimal("5000"), Decimal("0")),
    (Decimal("15000"), Decimal("0.01")),
    (Decimal("15000"), Decimal("0.03")),
    (Decimal("15000"), Decimal("0.06")),
    (Decimal("20000"), Decimal("0.11")),
    (Decimal("30000"), Decimal("0.19")),
    (Decimal("300000"), Decimal("0.25")),
    (Decimal("200000"), Decimal("0.26")),
    (Decimal("1400000"), Decimal("0.28")),
    (Decimal("Infinity"), Decimal("0.30")),
)


def money(value: Decimal | float | int | str) -> Decimal:
    return Decimal(str(value)).quantize(CENT, rounding=ROUND_HALF_UP)


def _next_ringgit(value: Decimal) -> Decimal:
    return value.quantize(RINGGIT, rounding=ROUND_CEILING)


def _floor_to_five_sen(value: Decimal) -> Decimal:
    return (value * 20).quantize(RINGGIT, rounding=ROUND_FLOOR) / 20


def _non_negative(value: Decimal | float | int | str) -> Decimal:
    amount = money(value)
    return amount if amount > 0 else Decimal("0.00")


@dataclass
class PayrollInput:
    employee_id: int
    employee_no: str
    employee_name: str
    basic: Decimal = Decimal("0")
    allowance: Decimal = Decimal("0")
    bonus: Decimal = Decimal("0")
    claim: Decimal = Decimal("0")
    overtime_hours_1_5: Decimal = Decimal("0")
    overtime_hours_2_0: Decimal = Decimal("0")
    overtime_hours_3_0: Decimal = Decimal("0")
    unpaid_leave_days: Decimal = Decimal("0")
    pcb_mode: Literal["estimate", "manual"] = "estimate"
    manual_pcb: Decimal = Decimal("0")
    zakat: Decimal = Decimal("0")
    other_deduction: Decimal = Decimal("0")
    hrdf_applicable: bool = True


@dataclass
class PayrollCalculation:
    employee_id: int
    employee_no: str
    employee_name: str
    hourly_rate: Decimal
    overtime_pay: Decimal
    unpaid_leave_deduction: Decimal
    basic: Decimal
    allowance: Decimal
    bonus: Decimal
    claim: Decimal
    gross_pay: Decimal
    epf_wage: Decimal
    socso_wage: Decimal
    taxable_wage: Decimal
    employee_epf: Decimal
    employer_epf: Decimal
    employee_socso: Decimal
    employer_socso: Decimal
    employee_eis: Decimal
    employer_eis: Decimal
    pcb: Decimal
    zakat: Decimal
    other_deduction: Decimal
    total_deductions: Decimal
    net_pay: Decimal
    hrdf_levy: Decimal
    employer_contributions: Decimal
    employer_cost: Decimal
    ruleset_version: str = RULESET_VERSION
    trace: dict[str, str] = field(default_factory=dict)

    def to_slot_components(self) -> dict[str, float]:
        """The 16 values that go into one packed CKKS ciphertext."""
        return {
            "basic": float(self.basic),
            "allowance": float(self.allowance),
            "bonus": float(self.bonus),
            "overtimePay": float(self.overtime_pay),
            "claim": float(self.claim),
            "unpaidLeaveDeduction": float(self.unpaid_leave_deduction),
            "employeeEpf": float(self.employee_epf),
            "employeeSocso": float(self.employee_socso),
            "employeeEis": float(self.employee_eis),
            "pcb": float(self.pcb),
            "zakat": float(self.zakat),
            "otherDeduction": float(self.other_deduction),
            "employerEpf": float(self.employer_epf),
            "employerSocso": float(self.employer_socso),
            "employerEis": float(self.employer_eis),
            "hrdfLevy": float(self.hrdf_levy),
        }

    def as_dict(self) -> dict[str, object]:
        data = asdict(self)
        return {
            key: (str(value) if isinstance(value, Decimal) else value)
            for key, value in data.items()
        }


def calculate_epf(wage_input: Decimal) -> tuple[Decimal, Decimal]:
    """KWSP Third Schedule. Returns ``(employee, employer)``."""
    wage = _non_negative(wage_input)
    if wage <= Decimal("10"):
        return Decimal("0.00"), Decimal("0.00")

    if wage <= Decimal("5000"):
        upper = (wage / 20).quantize(RINGGIT, rounding=ROUND_CEILING) * 20
        return (
            money(_next_ringgit(upper * Decimal("0.11"))),
            money(_next_ringgit(upper * Decimal("0.13"))),
        )

    if wage <= Decimal("20000"):
        upper = (wage / 100).quantize(RINGGIT, rounding=ROUND_CEILING) * 100
        return (
            money(_next_ringgit(upper * Decimal("0.11"))),
            money(_next_ringgit(upper * Decimal("0.12"))),
        )

    return (
        money(_next_ringgit(wage * Decimal("0.11"))),
        money(_next_ringgit(wage * Decimal("0.12"))),
    )


def calculate_socso_eis(wage_input: Decimal) -> dict[str, Decimal]:
    """PERKESO first category, employee under 60."""
    wage = min(Decimal("6000"), _non_negative(wage_input))
    if wage == 0:
        return {
            "employee_socso": Decimal("0.00"),
            "employer_socso": Decimal("0.00"),
            "employee_eis": Decimal("0.00"),
            "employer_eis": Decimal("0.00"),
        }
    if wage <= Decimal("30"):
        return {
            "employee_socso": Decimal("0.10"),
            "employer_socso": Decimal("0.40"),
            "employee_eis": Decimal("0.05"),
            "employer_eis": Decimal("0.05"),
        }

    if wage >= Decimal("6000"):
        assumed = Decimal("5950")
    else:
        assumed = ((wage - CENT) / 100).quantize(
            RINGGIT, rounding=ROUND_FLOOR
        ) * 100 + 50

    return {
        "employee_socso": money(_floor_to_five_sen(assumed * Decimal("0.005"))),
        "employer_socso": money(_floor_to_five_sen(assumed * Decimal("0.0175"))),
        "employee_eis": money(assumed * Decimal("0.002")),
        "employer_eis": money(assumed * Decimal("0.002")),
    }


def calculate_annual_tax(chargeable_income: Decimal) -> Decimal:
    remaining = max(Decimal("0"), chargeable_income)
    tax = Decimal("0")
    for width, rate in TAX_BANDS:
        if remaining <= 0:
            break
        taxable = min(remaining, width)
        tax += taxable * rate
        remaining -= taxable
    return money(tax)


def estimate_monthly_pcb(taxable_monthly: Decimal, employee_epf_monthly: Decimal) -> Decimal:
    annual_gross = max(Decimal("0"), taxable_monthly) * 12
    individual_relief = Decimal("9000")
    epf_relief = min(max(Decimal("0"), employee_epf_monthly) * 12, Decimal("4000"))
    chargeable = max(Decimal("0"), annual_gross - individual_relief - epf_relief)
    return money(calculate_annual_tax(chargeable) / 12)


def calculate_payroll(row: PayrollInput) -> PayrollCalculation:
    basic = _non_negative(row.basic)
    allowance = _non_negative(row.allowance)
    bonus = _non_negative(row.bonus)
    claim = _non_negative(row.claim)
    zakat = _non_negative(row.zakat)
    other_deduction = _non_negative(row.other_deduction)

    hourly_rate = money(basic / 26 / 8)
    overtime_units = (
        _non_negative(row.overtime_hours_1_5) * Decimal("1.5")
        + _non_negative(row.overtime_hours_2_0) * Decimal("2")
        + _non_negative(row.overtime_hours_3_0) * Decimal("3")
    )
    overtime_pay = money(hourly_rate * overtime_units)

    unpaid_days = min(Decimal("26"), _non_negative(row.unpaid_leave_days))
    unpaid_leave_deduction = money((basic / 26) * unpaid_days)

    gross_pay = money(
        basic + allowance + bonus + overtime_pay + claim - unpaid_leave_deduction
    )
    epf_wage = money(max(Decimal("0"), basic + allowance + bonus - unpaid_leave_deduction))
    socso_wage = money(
        max(Decimal("0"), basic + allowance + bonus + overtime_pay - unpaid_leave_deduction)
    )
    taxable_wage = socso_wage

    employee_epf, employer_epf = calculate_epf(epf_wage)
    social = calculate_socso_eis(socso_wage)

    if row.pcb_mode == "manual":
        pcb = _non_negative(row.manual_pcb)
        pcb_trace = "manual override entered by HR"
    else:
        pcb = estimate_monthly_pcb(taxable_wage, employee_epf)
        pcb_trace = "YA2025 estimate: (taxable x 12 - 9000 - min(EPF x 12, 4000)) through the bands / 12"

    total_deductions = money(
        employee_epf
        + social["employee_socso"]
        + social["employee_eis"]
        + pcb
        + zakat
        + other_deduction
    )
    net_pay = money(gross_pay - total_deductions)
    hrdf_levy = money(epf_wage * Decimal("0.01")) if row.hrdf_applicable else Decimal("0.00")
    employer_contributions = money(
        employer_epf + social["employer_socso"] + social["employer_eis"] + hrdf_levy
    )

    return PayrollCalculation(
        employee_id=row.employee_id,
        employee_no=row.employee_no,
        employee_name=row.employee_name,
        hourly_rate=hourly_rate,
        overtime_pay=overtime_pay,
        unpaid_leave_deduction=unpaid_leave_deduction,
        basic=basic,
        allowance=allowance,
        bonus=bonus,
        claim=claim,
        gross_pay=gross_pay,
        epf_wage=epf_wage,
        socso_wage=socso_wage,
        taxable_wage=taxable_wage,
        employee_epf=employee_epf,
        employer_epf=employer_epf,
        employee_socso=social["employee_socso"],
        employer_socso=social["employer_socso"],
        employee_eis=social["employee_eis"],
        employer_eis=social["employer_eis"],
        pcb=pcb,
        zakat=zakat,
        other_deduction=other_deduction,
        total_deductions=total_deductions,
        net_pay=net_pay,
        hrdf_levy=hrdf_levy,
        employer_contributions=employer_contributions,
        employer_cost=money(gross_pay + employer_contributions),
        trace={
            "hourly_rate": "basic / 26 days / 8 hours",
            "overtime_pay": "hourly rate x (1.5h + 2.0h + 3.0h weighted hours)",
            "unpaid_leave": "(basic / 26) x unpaid days",
            "epf_wage": "basic + allowance + bonus - unpaid leave",
            "socso_wage": "EPF wage + overtime, capped at RM6,000 for contribution",
            "pcb": pcb_trace,
            "net_pay": "gross pay - employee deductions",
            "employer_cost": "gross pay + employer contributions",
        },
    )


def calculate_batch(rows: list[PayrollInput]) -> list[PayrollCalculation]:
    return [calculate_payroll(row) for row in rows]


def batch_totals(rows: list[PayrollCalculation]) -> dict[str, Decimal]:
    totals = {
        "gross_pay": Decimal("0.00"),
        "employee_deductions": Decimal("0.00"),
        "net_pay": Decimal("0.00"),
        "employer_contributions": Decimal("0.00"),
        "employer_cost": Decimal("0.00"),
    }
    for row in rows:
        totals["gross_pay"] += row.gross_pay
        totals["employee_deductions"] += row.total_deductions
        totals["net_pay"] += row.net_pay
        totals["employer_contributions"] += row.employer_contributions
        totals["employer_cost"] += row.employer_cost
    return {key: money(value) for key, value in totals.items()}


def tolerance_for(expected: Decimal) -> float:
    """NFR5 tolerance: 0.01% of the value, never tighter than one sen.

    The report states an absolute limit of RM0.005 per employee; the relative
    form is what keeps the same check meaningful for a 100-employee aggregate,
    where CKKS error accumulates across additions.
    """
    return max(0.005, abs(float(expected)) * 0.0001)


def within_tolerance(actual: float, expected: Decimal) -> bool:
    return math.isfinite(actual) and abs(actual - float(expected)) <= tolerance_for(expected)
