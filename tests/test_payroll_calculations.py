"""Statutory payroll rules and their boundaries.

These run without the stack. They pin the behaviour the report's Table 2.1
components depend on, including the band edges where an off-by-one in a
schedule lookup would silently change everybody's contribution.
"""

from __future__ import annotations

from decimal import Decimal

import pytest

from awana_common.payroll import (
    CALCULATION_BASIS,
    RULESET_VERSION,
    PayrollInput,
    batch_totals,
    calculate_annual_tax,
    calculate_epf,
    calculate_payroll,
    calculate_socso_eis,
    estimate_monthly_pcb,
    money,
    tolerance_for,
    within_tolerance,
)
from awana_common.slots import (
    BLOCK_SIZE,
    NET_PAY_WEIGHTS,
    SLOT_ORDER,
    net_pay_from_components,
)


def row(**changes) -> PayrollInput:
    base = {
        "employee_id": 1,
        "employee_no": "MAS-4001",
        "employee_name": "Synthetic Employee",
        "basic": Decimal("4000"),
    }
    base.update(changes)
    return PayrollInput(**base)


class TestEpf:
    """KWSP Third Schedule, citizen under 60."""

    def test_below_the_floor_contributes_nothing(self):
        assert calculate_epf(Decimal("10.00")) == (Decimal("0.00"), Decimal("0.00"))
        assert calculate_epf(Decimal("0")) == (Decimal("0.00"), Decimal("0.00"))

    def test_just_above_the_floor_contributes(self):
        employee, employer = calculate_epf(Decimal("10.01"))
        assert employee > 0 and employer > 0

    @pytest.mark.parametrize("wage", ["19.99", "20.00", "20.01"])
    def test_twenty_ringgit_steps_below_5000(self, wage):
        """Wages below RM5,000 round up to the next RM20 schedule row."""
        employee, employer = calculate_epf(Decimal(wage))
        upper = Decimal("20") if Decimal(wage) <= 20 else Decimal("40")
        assert employee == money((upper * Decimal("0.11")).to_integral_value(rounding="ROUND_CEILING"))
        assert employer == money((upper * Decimal("0.13")).to_integral_value(rounding="ROUND_CEILING"))

    def test_employer_rate_changes_at_5000(self):
        """13% at or below RM5,000, 12% above it."""
        _, employer_at = calculate_epf(Decimal("5000.00"))
        _, employer_above = calculate_epf(Decimal("5000.01"))
        assert employer_at == Decimal("650.00")
        # RM5,000.01 rounds to the RM5,100 row at 12%.
        assert employer_above == Decimal("612.00")

    def test_above_20000_uses_a_flat_percentage(self):
        employee, employer = calculate_epf(Decimal("25000.00"))
        assert employee == Decimal("2750.00")
        assert employer == Decimal("3000.00")


class TestSocsoEis:
    """PERKESO first category, RM6,000 ceiling."""

    def test_zero_wage_contributes_nothing(self):
        result = calculate_socso_eis(Decimal("0"))
        assert set(result.values()) == {Decimal("0.00")}

    def test_lowest_band(self):
        result = calculate_socso_eis(Decimal("25.00"))
        assert result["employee_socso"] == Decimal("0.10")
        assert result["employer_socso"] == Decimal("0.40")

    def test_ceiling_is_applied(self):
        at_ceiling = calculate_socso_eis(Decimal("6000.00"))
        above = calculate_socso_eis(Decimal("25000.00"))
        assert at_ceiling == above, "wages above RM6,000 must not raise the contribution"

    def test_assumed_wage_band(self):
        """A RM3,050 wage sits in the RM3,000-3,100 band, assumed at RM3,050."""
        result = calculate_socso_eis(Decimal("3050.00"))
        assert result["employee_socso"] == Decimal("15.25")
        assert result["employee_eis"] == Decimal("6.10")


class TestPcb:
    def test_zero_below_the_relief_threshold(self):
        assert estimate_monthly_pcb(Decimal("700"), Decimal("77")) == Decimal("0.00")

    def test_rises_with_income(self):
        low = estimate_monthly_pcb(Decimal("5000"), Decimal("550"))
        high = estimate_monthly_pcb(Decimal("12000"), Decimal("1320"))
        assert high > low > 0

    def test_first_band_is_tax_free(self):
        assert calculate_annual_tax(Decimal("5000")) == Decimal("0.00")
        assert calculate_annual_tax(Decimal("5001")) > 0

    def test_manual_override_wins(self):
        result = calculate_payroll(
            row(basic=Decimal("9000"), pcb_mode="manual", manual_pcb=Decimal("123.45"))
        )
        assert result.pcb == Decimal("123.45")
        assert "manual" in result.trace["pcb"]

    def test_estimate_is_labelled_as_an_estimate(self):
        assert "estimate" in CALCULATION_BASIS["pcb"].lower()


class TestOvertimeAndUnpaidLeave:
    def test_hourly_rate_uses_the_26_day_8_hour_divisor(self):
        result = calculate_payroll(row(basic=Decimal("2600")))
        assert result.hourly_rate == Decimal("12.50")

    def test_multipliers_compound_correctly(self):
        result = calculate_payroll(
            row(
                basic=Decimal("2600"),
                overtime_hours_1_5=Decimal("2"),
                overtime_hours_2_0=Decimal("1"),
                overtime_hours_3_0=Decimal("1"),
            )
        )
        # 12.50 x (2*1.5 + 1*2 + 1*3) = 12.50 x 8 = 100.00
        assert result.overtime_pay == Decimal("100.00")

    def test_full_month_of_unpaid_leave_cancels_basic(self):
        result = calculate_payroll(
            row(basic=Decimal("2600"), unpaid_leave_days=Decimal("26"))
        )
        assert result.unpaid_leave_deduction == Decimal("2600.00")
        assert result.epf_wage == Decimal("0.00")

    def test_unpaid_leave_is_capped_at_the_month(self):
        result = calculate_payroll(
            row(basic=Decimal("2600"), unpaid_leave_days=Decimal("40"))
        )
        assert result.unpaid_leave_deduction == Decimal("2600.00")


class TestNetPayIdentity:
    def test_net_pay_is_gross_minus_employee_deductions(self):
        result = calculate_payroll(
            row(
                basic=Decimal("6500"),
                allowance=Decimal("400"),
                bonus=Decimal("1000"),
                claim=Decimal("250"),
                overtime_hours_1_5=Decimal("6"),
                zakat=Decimal("50"),
                other_deduction=Decimal("20"),
            )
        )
        assert result.net_pay == money(result.gross_pay - result.total_deductions)

    def test_employer_cost_excludes_employee_deductions(self):
        result = calculate_payroll(row(basic=Decimal("8000")))
        assert result.employer_cost == money(
            result.gross_pay + result.employer_contributions
        )

    def test_hrdf_only_when_registered(self):
        with_levy = calculate_payroll(row(basic=Decimal("5000"), hrdf_applicable=True))
        without = calculate_payroll(row(basic=Decimal("5000"), hrdf_applicable=False))
        assert with_levy.hrdf_levy > 0
        assert without.hrdf_levy == Decimal("0.00")
        assert without.net_pay == with_levy.net_pay, "the levy is an employer cost"

    def test_slot_components_reproduce_net_pay(self):
        """The 16 encrypted slots must be sufficient to recompute net pay.

        This is the contract the homomorphic circuit relies on: if the packed
        vector plus the weight mask does not equal the plaintext net pay, the
        server would compute something the payslip cannot justify.
        """
        result = calculate_payroll(
            row(
                basic=Decimal("7200"),
                allowance=Decimal("710"),
                bonus=Decimal("500"),
                claim=Decimal("120"),
                overtime_hours_1_5=Decimal("8"),
                unpaid_leave_days=Decimal("1"),
                zakat=Decimal("50"),
                other_deduction=Decimal("15.50"),
            )
        )
        components = result.to_slot_components()
        assert len(components) == BLOCK_SIZE
        assert set(components) == set(SLOT_ORDER)
        assert net_pay_from_components(components) == result.net_pay

    def test_employer_slots_carry_no_weight(self):
        for index, name in enumerate(SLOT_ORDER):
            if name.startswith("employer") or name == "hrdfLevy":
                assert NET_PAY_WEIGHTS[index] == 0, f"{name} must not move net pay"


class TestBatchTotals:
    def test_totals_are_the_sum_of_the_lines(self):
        rows = [
            calculate_payroll(row(employee_id=i, basic=Decimal(3000 + i * 500)))
            for i in range(1, 6)
        ]
        totals = batch_totals(rows)
        assert totals["net_pay"] == money(sum(r.net_pay for r in rows))
        assert totals["gross_pay"] == money(sum(r.gross_pay for r in rows))


class TestTolerance:
    def test_never_tighter_than_half_a_sen(self):
        assert tolerance_for(Decimal("1.00")) == 0.005

    def test_scales_with_the_aggregate(self):
        assert tolerance_for(Decimal("100000.00")) == pytest.approx(10.0)

    def test_within_tolerance_rejects_a_real_discrepancy(self):
        assert within_tolerance(1000.0001, Decimal("1000.00"))
        assert not within_tolerance(1000.10, Decimal("1000.00"))


def test_ruleset_version_is_pinned():
    """A silent change of statutory assumptions must be a visible diff."""
    assert RULESET_VERSION == "my-statutory-2025.10"
    assert CALCULATION_BASIS["version"] == RULESET_VERSION
