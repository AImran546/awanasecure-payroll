"""CKKS packing contract, mirrored from services/sealbridge/src/params.mjs.

If either file changes the other must change with it; tests/test_slot_contract.py
parses the JavaScript module and asserts the two definitions agree, so drift is
a build failure rather than a silent accuracy bug.
"""

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal
from typing import Mapping

CKKS_PARAMS = {
    "scheme": "CKKS",
    "polyModulusDegree": 8192,
    "coeffModulusBits": [60, 40, 40, 60],
    "scaleBits": 40,
    "securityLevel": 128,
}

BLOCK_SIZE = 16

SLOT_ORDER: tuple[str, ...] = (
    "basic",
    "allowance",
    "bonus",
    "overtimePay",
    "claim",
    "unpaidLeaveDeduction",
    "employeeEpf",
    "employeeSocso",
    "employeeEis",
    "pcb",
    "zakat",
    "otherDeduction",
    "employerEpf",
    "employerSocso",
    "employerEis",
    "hrdfLevy",
)

NET_PAY_WEIGHTS: tuple[int, ...] = (
    1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1, 0, 0, 0, 0,
)

EARNING_SLOTS = ("basic", "allowance", "bonus", "overtimePay", "claim")
EMPLOYEE_DEDUCTION_SLOTS = (
    "employeeEpf",
    "employeeSocso",
    "employeeEis",
    "pcb",
    "zakat",
    "otherDeduction",
)
EMPLOYER_SLOTS = ("employerEpf", "employerSocso", "employerEis", "hrdfLevy")

PACKING_VERSION = "ckks-8192-block16-v1"

TWO_PLACES = Decimal("0.01")


def quantise(value: Decimal | float | int | str) -> Decimal:
    return Decimal(str(value)).quantize(TWO_PLACES, rounding=ROUND_HALF_UP)


def net_pay_from_components(components: Mapping[str, float]) -> Decimal:
    """Plaintext baseline used to verify the homomorphic result (NFR5)."""
    total = Decimal("0")
    for index, name in enumerate(SLOT_ORDER):
        weight = NET_PAY_WEIGHTS[index]
        if weight == 0:
            continue
        total += Decimal(weight) * Decimal(str(components.get(name, 0) or 0))
    return quantise(total)


def gross_pay_from_components(components: Mapping[str, float]) -> Decimal:
    total = Decimal("0")
    for name in EARNING_SLOTS:
        total += Decimal(str(components.get(name, 0) or 0))
    total -= Decimal(str(components.get("unpaidLeaveDeduction", 0) or 0))
    return quantise(total)


def employee_deductions_from_components(components: Mapping[str, float]) -> Decimal:
    total = Decimal("0")
    for name in EMPLOYEE_DEDUCTION_SLOTS:
        total += Decimal(str(components.get(name, 0) or 0))
    return quantise(total)


def employer_contributions_from_components(components: Mapping[str, float]) -> Decimal:
    total = Decimal("0")
    for name in EMPLOYER_SLOTS:
        total += Decimal(str(components.get(name, 0) or 0))
    return quantise(total)
