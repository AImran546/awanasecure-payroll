"""Request models for the employee and operational-input endpoints.

Two rules shape everything here.

First, **no salary field may reach this API**. The employee models forbid
unknown keys outright and additionally name the salary-shaped keys explicitly,
so a client that posts ``{"basic": "5000"}`` is rejected with a message that
says why rather than having the value silently ignored. FR2 stores an employee
record; a salary figure exists only as CKKS ciphertext created in the HR
browser.

Second, money that legitimately crosses this boundary -- the claim amount, which
section 4.4.4 of the report places in the operational-input scope -- arrives as
a decimal *string* and is parsed with ``Decimal``. ``float`` never touches it.
"""

from __future__ import annotations

import re
from datetime import date
from decimal import Decimal, InvalidOperation
from typing import Annotated, Any, Literal, TypeVar

from flask import request
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    field_validator,
    model_validator,
)
from pydantic import ValidationError as PydanticValidationError

from awana_common.errors import ValidationError

#: Malaysian NRIC: YYMMDD-PB-###G. Stored with its dashes so the format stays
#: self-describing in the database and in any export.
NRIC_PATTERN = re.compile(r"^\d{6}-\d{2}-\d{4}$")

EMPLOYEE_NO_PATTERN = re.compile(r"^[A-Z0-9][A-Z0-9\-/]{1,28}[A-Z0-9]$")

BANK_ACCOUNT_PATTERN = re.compile(r"^\d{8,20}$")

#: Keys that would carry a salary figure into an employee record. They are
#: rejected by name so the caller gets a diagnosis rather than a silently
#: dropped field.
SALARY_FIELD_NAMES = frozenset(
    {
        "salary",
        "basic",
        "basic_salary",
        "basicsalary",
        "monthly_salary",
        "monthlysalary",
        "gross",
        "gross_pay",
        "grosspay",
        "net",
        "net_pay",
        "netpay",
        "allowance",
        "allowances",
        "bonus",
        "wage",
        "wages",
        "pay",
        "pay_rate",
        "payrate",
        "rate",
        "remuneration",
        "compensation",
        "epf",
        "socso",
        "eis",
        "pcb",
        "zakat",
        "components",
        "packed_components",
    }
)

Str1 = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
ShortText = Annotated[str, StringConstraints(strip_whitespace=True, max_length=1000)]
Name = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=2, max_length=100)
]
Label = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=2, max_length=40)
]


def _normalise_key(key: str) -> str:
    return key.strip().lower().replace("-", "_").replace(" ", "_")


def reject_salary_fields(payload: Any) -> None:
    """Invariant 1 of the build contract, enforced at the edge of the API.

    Called before validation so the offending value is never bound to a model,
    never logged and never echoed back: the message names the key only.
    """
    if not isinstance(payload, dict):
        return
    offending = sorted(
        {str(key) for key in payload if _normalise_key(str(key)) in SALARY_FIELD_NAMES}
    )
    if offending:
        raise ValidationError(
            "An employee record cannot carry a salary value. Salary is entered "
            "in the payroll screen and encrypted in the browser before it "
            "leaves it.",
            code="salary_field_forbidden",
            details={"rejected_fields": offending},
        )


def decimal_string(value: str, *, field: str, places: int = 2) -> Decimal:
    """Parses a money or quantity string. A float is never accepted."""
    try:
        amount = Decimal(str(value).strip())
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"{field} must be a decimal string such as \"120.50\"") from exc
    if not amount.is_finite():
        raise ValueError(f"{field} must be a finite amount")
    exponent = amount.as_tuple().exponent
    if isinstance(exponent, int) and -exponent > places:
        raise ValueError(f"{field} may not have more than {places} decimal places")
    return amount


def _bounded(value: str, *, field: str, low: Decimal, high: Decimal, strict_low: bool) -> str:
    amount = decimal_string(value, field=field)
    too_small = amount <= low if strict_low else amount < low
    if too_small or amount > high:
        boundary = "greater than" if strict_low else "at least"
        raise ValueError(f"{field} must be {boundary} {low} and no more than {high}")
    return str(amount)


def day_count(value: str) -> str:
    return _bounded(
        value, field="days", low=Decimal("0"), high=Decimal("31"), strict_low=False
    )


def positive_days(value: str) -> str:
    return _bounded(
        value, field="days", low=Decimal("0"), high=Decimal("31"), strict_low=True
    )


def overtime_hours(value: str) -> str:
    return _bounded(
        value, field="hours", low=Decimal("0"), high=Decimal("24"), strict_low=True
    )


def claim_amount(value: str) -> str:
    return _bounded(
        value,
        field="amount",
        low=Decimal("0"),
        high=Decimal("9999999999.99"),
        strict_low=True,
    )


def normalised_email(value: str | None) -> str | None:
    if value in (None, ""):
        return None
    assert value is not None
    if "@" not in value or value.startswith("@") or value.endswith("@"):
        raise ValueError("email must contain a local part and a domain")
    return value.lower()


def normalised_bank_account(value: str | None) -> str | None:
    if value in (None, ""):
        return None
    assert value is not None
    digits = value.replace(" ", "").replace("-", "")
    if not BANK_ACCOUNT_PATTERN.match(digits):
        raise ValueError("bank_account_number must be 8 to 20 digits")
    return digits


class StrictModel(BaseModel):
    """Rejects unknown keys, so a typo cannot become a silently ignored field."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


ModelT = TypeVar("ModelT", bound=StrictModel)


def parse_body(model: type[ModelT], *, required: bool = True) -> ModelT:
    """Validates the request body against ``model``.

    Every write endpoint in the employee and operational blueprints goes through
    here, which is what makes the salary-field refusal unconditional rather than
    something each view has to remember.
    """
    payload = request.get_json(silent=True)
    if payload is None:
        if required:
            raise ValidationError(
                "A JSON request body is required.", code="body_required"
            )
        payload = {}
    if not isinstance(payload, dict):
        raise ValidationError(
            "The request body must be a JSON object.", code="body_invalid"
        )

    reject_salary_fields(payload)

    try:
        return model(**payload)
    except PydanticValidationError as exc:
        raise ValidationError(
            "The request could not be validated.",
            code="validation_failed",
            details={
                "fields": [
                    {
                        "field": ".".join(str(part) for part in error["loc"]) or "body",
                        "message": error["msg"],
                    }
                    for error in exc.errors()
                ]
            },
        ) from exc


# --------------------------------------------------------------------------
# Employees (FR2)
# --------------------------------------------------------------------------


class EmployeeCreate(StrictModel):
    employee_no: Annotated[str, StringConstraints(strip_whitespace=True, max_length=30)]
    name: Name
    ic_number: Annotated[str, StringConstraints(strip_whitespace=True, max_length=14)]
    position: Name
    department: Name
    email: Annotated[str, StringConstraints(strip_whitespace=True, max_length=120)] | None = None
    date_joined: date | None = None
    bank_name: Annotated[str, StringConstraints(strip_whitespace=True, max_length=80)] | None = None
    bank_account_number: Annotated[
        str, StringConstraints(strip_whitespace=True, max_length=24)
    ] | None = None
    hrdf_applicable: bool = True

    @field_validator("employee_no")
    @classmethod
    def _check_employee_no(cls, value: str) -> str:
        upper = value.upper()
        if not EMPLOYEE_NO_PATTERN.match(upper):
            raise ValueError(
                "employee_no must be 3 to 30 characters of A-Z, 0-9, '-' or '/', "
                "starting and ending with an alphanumeric character"
            )
        return upper

    @field_validator("ic_number")
    @classmethod
    def _check_ic(cls, value: str) -> str:
        if not NRIC_PATTERN.match(value):
            raise ValueError(
                "ic_number must be a Malaysian NRIC in the form 000000-00-0000"
            )
        return value

    @field_validator("email")
    @classmethod
    def _check_email(cls, value: str | None) -> str | None:
        return normalised_email(value)

    @field_validator("bank_account_number")
    @classmethod
    def _check_bank_account(cls, value: str | None) -> str | None:
        return normalised_bank_account(value)

    @model_validator(mode="after")
    def _bank_pair(self) -> "EmployeeCreate":
        if self.bank_account_number and not self.bank_name:
            raise ValueError("bank_name is required when a bank account number is given")
        return self


class EmployeeUpdate(StrictModel):
    """Every field optional; ``version_id`` is mandatory for optimistic locking.

    ``employee_no`` and ``ic_number`` are deliberately absent. They identify the
    person across historical payroll lines, so editing one would re-key evidence
    that is meant to be preserved; a correction there is a new record.
    """

    version_id: int = Field(ge=1)
    name: Name | None = None
    position: Name | None = None
    department: Name | None = None
    email: Annotated[str, StringConstraints(strip_whitespace=True, max_length=120)] | None = None
    date_joined: date | None = None
    bank_name: Annotated[str, StringConstraints(strip_whitespace=True, max_length=80)] | None = None
    bank_account_number: Annotated[
        str, StringConstraints(strip_whitespace=True, max_length=24)
    ] | None = None
    hrdf_applicable: bool | None = None

    @field_validator("email")
    @classmethod
    def _check_email(cls, value: str | None) -> str | None:
        return normalised_email(value)

    @field_validator("bank_account_number")
    @classmethod
    def _check_bank_account(cls, value: str | None) -> str | None:
        return normalised_bank_account(value)


class EmployeeDeactivate(StrictModel):
    reason: ShortText | None = None


# --------------------------------------------------------------------------
# Operational inputs (FR3)
# --------------------------------------------------------------------------


class PeriodMixin(StrictModel):
    period_year: int = Field(ge=2000, le=2999)
    period_month: int = Field(ge=1, le=12)


class AttendanceCreate(PeriodMixin):
    employee_id: int = Field(ge=1)
    days_present: str = "0"
    days_absent: str = "0"
    remarks: ShortText | None = None

    @field_validator("days_present", "days_absent")
    @classmethod
    def _check_days(cls, value: str) -> str:
        return day_count(value)


class AttendanceUpdate(StrictModel):
    days_present: str | None = None
    days_absent: str | None = None
    remarks: ShortText | None = None

    @field_validator("days_present", "days_absent")
    @classmethod
    def _check_days(cls, value: str | None) -> str | None:
        return None if value is None else day_count(value)


class LeaveCreate(PeriodMixin):
    employee_id: int = Field(ge=1)
    leave_type: Label
    start_date: date
    end_date: date
    days: Str1
    unpaid: bool = False
    reason: ShortText | None = None

    @field_validator("days")
    @classmethod
    def _check_days(cls, value: str) -> str:
        return positive_days(value)

    @model_validator(mode="after")
    def _check_range(self) -> "LeaveCreate":
        if self.end_date < self.start_date:
            raise ValueError("end_date cannot precede start_date")
        return self


class LeaveUpdate(StrictModel):
    leave_type: Label | None = None
    start_date: date | None = None
    end_date: date | None = None
    days: str | None = None
    unpaid: bool | None = None
    reason: ShortText | None = None

    @field_validator("days")
    @classmethod
    def _check_days(cls, value: str | None) -> str | None:
        return None if value is None else positive_days(value)

    @model_validator(mode="after")
    def _check_range(self) -> "LeaveUpdate":
        if self.start_date and self.end_date and self.end_date < self.start_date:
            raise ValueError("end_date cannot precede start_date")
        return self


class ClaimCreate(PeriodMixin):
    """The claim amount is plaintext by the exception recorded in models.py.

    It is a reimbursement the HR Manager has to read in order to approve it, and
    it becomes a salary component only once the browser packs it into ciphertext.
    """

    employee_id: int = Field(ge=1)
    claim_type: Label
    amount: Str1
    incurred_on: date | None = None
    description: ShortText | None = None
    receipt_reference: Annotated[
        str, StringConstraints(strip_whitespace=True, max_length=80)
    ] | None = None

    @field_validator("amount")
    @classmethod
    def _check_amount(cls, value: str) -> str:
        return claim_amount(value)


class ClaimUpdate(StrictModel):
    claim_type: Label | None = None
    amount: str | None = None
    incurred_on: date | None = None
    description: ShortText | None = None
    receipt_reference: Annotated[
        str, StringConstraints(strip_whitespace=True, max_length=80)
    ] | None = None

    @field_validator("amount")
    @classmethod
    def _check_amount(cls, value: str | None) -> str | None:
        return None if value is None else claim_amount(value)


class OvertimeCreate(PeriodMixin):
    employee_id: int = Field(ge=1)
    work_date: date
    hours: Str1
    #: The check constraint on overtime_record only admits these three rates.
    multiplier: Literal["1.5", "2.0", "3.0"] = "1.5"
    justification: ShortText | None = None

    @field_validator("hours")
    @classmethod
    def _check_hours(cls, value: str) -> str:
        return overtime_hours(value)

    @model_validator(mode="after")
    def _work_date_in_period(self) -> "OvertimeCreate":
        if (self.work_date.year, self.work_date.month) != (
            self.period_year,
            self.period_month,
        ):
            raise ValueError("work_date must fall inside the declared payroll period")
        return self


class OvertimeUpdate(StrictModel):
    work_date: date | None = None
    hours: str | None = None
    multiplier: Literal["1.5", "2.0", "3.0"] | None = None
    justification: ShortText | None = None

    @field_validator("hours")
    @classmethod
    def _check_hours(cls, value: str | None) -> str | None:
        return None if value is None else overtime_hours(value)


class DecisionBody(StrictModel):
    """Approve or reject. The blueprint requires a comment on reject."""

    manager_comment: ShortText | None = None
