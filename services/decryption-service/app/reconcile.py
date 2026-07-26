"""Reconciling the decrypted aggregate against the signed control total.

CKKS is an *approximate* scheme: adding a hundred encrypted net-pay values back
does not return the exact ringgit figure the HR Checker signed, it returns
something a few micro-cents away from it. So the check has two halves and both
must hold:

  1. the raw difference is inside a tolerance of max(RM0.005, 0.01% of the
     control total) -- the absolute floor is the report's per-employee limit,
     the relative term is what keeps the same test meaningful once error has
     accumulated across a whole batch;
  2. the two agree exactly once rounded to sen, which is the number that will
     actually be paid.

Half (1) without (2) would accept a payment that is a sen out. Half (2) without
(1) would accept an aggregate whose error happened to land on the right side of
a rounding boundary, hiding a genuine drift in the ciphertext.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation

ABSOLUTE_TOLERANCE = Decimal("0.005")
RELATIVE_TOLERANCE = Decimal("0.0001")

CENT = Decimal("0.01")
MICRO = Decimal("0.000001")


def _micro(value: Decimal) -> str:
    # Adding zero normalises Decimal("-0.000000") to "0.000000"; a signed zero
    # in a reconciliation report reads as a defect even when it is not one.
    return f"{(value.quantize(MICRO, rounding=ROUND_HALF_UP) + Decimal('0')):f}"


@dataclass(frozen=True)
class Reconciliation:
    """The whole outcome, as strings, ready for an event row or a response."""

    decrypted_total: str
    signed_control_total: str
    delta: str
    tolerance: str
    reconciled: bool
    reason: str

    def as_metadata(self) -> dict[str, object]:
        """The subset that may cross the trust boundary.

        ``decrypted_total`` is withheld: the signed control total is the one
        plaintext aggregate the build contract authorises outside this service,
        and echoing the decrypted figure back would quietly add a second.
        """
        return {
            "signed_control_total": self.signed_control_total,
            "delta": self.delta,
            "tolerance": self.tolerance,
            "reconciled": self.reconciled,
            "reason": self.reason,
        }


def tolerance_for(signed_control_total: Decimal) -> Decimal:
    relative = abs(signed_control_total) * RELATIVE_TOLERANCE
    return max(ABSOLUTE_TOLERANCE, relative).quantize(
        MICRO, rounding=ROUND_HALF_UP
    )


def reconcile(
    decrypted_aggregate: float, signed_control_total: Decimal
) -> Reconciliation:
    """Decides whether a decrypted batch aggregate matches what was signed."""
    control = Decimal(signed_control_total).quantize(CENT, rounding=ROUND_HALF_UP)
    tolerance = tolerance_for(control)

    if not isinstance(decrypted_aggregate, (int, float)) or not math.isfinite(
        float(decrypted_aggregate)
    ):
        return Reconciliation(
            decrypted_total="nan",
            signed_control_total=f"{control:f}",
            delta="nan",
            tolerance=f"{tolerance:f}",
            reconciled=False,
            reason="the decrypted aggregate is not a finite number",
        )

    try:
        decrypted = Decimal(str(float(decrypted_aggregate)))
    except InvalidOperation:  # pragma: no cover - guarded by isfinite above
        decrypted = Decimal("0")

    delta = (decrypted - control).copy_abs()
    within_tolerance = delta <= tolerance
    rounded = decrypted.quantize(CENT, rounding=ROUND_HALF_UP)
    rounds_equal = rounded == control

    if within_tolerance and rounds_equal:
        reason = "within tolerance and equal to the sen after rounding"
    elif not within_tolerance:
        reason = (
            f"difference {_micro(delta)} exceeds the tolerance "
            f"{_micro(tolerance)}"
        )
    else:
        reason = "values differ once rounded to two decimals"

    return Reconciliation(
        decrypted_total=_micro(decrypted),
        signed_control_total=f"{control:f}",
        delta=_micro(delta),
        tolerance=_micro(tolerance),
        reconciled=within_tolerance and rounds_equal,
        reason=reason,
    )
