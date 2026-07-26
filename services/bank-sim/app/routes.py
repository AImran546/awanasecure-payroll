"""Bank simulator endpoints.

Two audiences, two credentials, no overlap:

  * the company's Finance Decryption Service presents ``X-Bank-Token`` to
    submit a payment file and to poll its status;
  * a ``bank_admin`` presents ``X-Bank-Admin-Token`` to look at what the bank
    has received.

Neither credential is a payroll role, and neither grants anything beyond the
payment instruction itself.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from decimal import Decimal, InvalidOperation
from typing import Any

from flask import Blueprint, current_app, jsonify, request

from app.factory import BankError, PaymentLedger, ReceivedInstruction, utcnow

health_bp = Blueprint("health", __name__)
bp = Blueprint("payments", __name__, url_prefix="/v1")
admin_bp = Blueprint("admin", __name__, url_prefix="/v1/admin")

MAX_LINES = 5000


def ledger() -> PaymentLedger:
    return current_app.extensions["ledger"]


def _check_token(header: str, config_key: str) -> None:
    expected = str(current_app.config[config_key])
    provided = request.headers.get(header, "")
    if not hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8")):
        raise BankError(
            "A valid bank channel credential is required.",
            code="bank_unauthorised",
            status_code=401,
        )


def _body() -> dict[str, Any]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise BankError(
            "A JSON payment instruction is required.", code="invalid_instruction"
        )
    return payload


def _text(body: dict[str, Any], key: str, max_length: int) -> str:
    value = body.get(key)
    if not isinstance(value, str) or not value.strip():
        raise BankError(f"{key} is required.", code="field_required", status_code=422)
    value = value.strip()
    if len(value) > max_length:
        raise BankError(f"{key} is too long.", code="field_too_long", status_code=422)
    return value


def _amount(value: Any, *, field_name: str) -> Decimal:
    """Amounts arrive as decimal strings; a JSON number is refused outright.

    A float that has already been through a JSON parser has already lost the
    argument, so the bank does not accept one.
    """
    if not isinstance(value, str):
        raise BankError(
            f"{field_name} must be a decimal string.",
            code="money_must_be_string",
            status_code=422,
        )
    try:
        amount = Decimal(value.strip())
    except InvalidOperation as exc:
        raise BankError(
            f"{field_name} is not a valid amount.",
            code="field_invalid",
            status_code=422,
        ) from exc
    if not amount.is_finite() or amount != amount.quantize(Decimal("0.01")):
        raise BankError(
            f"{field_name} must be an amount in sen.",
            code="field_invalid",
            status_code=422,
        )
    return amount


def _digest(payload: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


@health_bp.get("/health")
def health():
    return (
        jsonify(
            {
                "service": "awanasecure-bank-sim",
                "status": "ok",
                "bank_code": current_app.config["BANK_CODE"],
                "bank_name": current_app.config["BANK_NAME"],
                "holds_cryptographic_keys": False,
                "received_instructions": len(ledger().all()),
            }
        ),
        200,
    )


@bp.post("/payments")
def receive_payment():
    _check_token("X-Bank-Token", "BANK_CHANNEL_TOKEN")
    body = _body()

    batch_reference = _text(body, "batch_reference", 64)
    currency = (body.get("currency") or "MYR")
    if not isinstance(currency, str) or len(currency.strip()) != 3:
        raise BankError(
            "currency must be a three-letter code.",
            code="field_invalid",
            status_code=422,
        )
    currency = currency.strip().upper()

    total_amount = _amount(body.get("total_amount"), field_name="total_amount")
    if total_amount <= 0:
        raise BankError(
            "total_amount must be positive.", code="field_invalid", status_code=422
        )

    raw_lines = body.get("lines")
    if not isinstance(raw_lines, list) or not raw_lines:
        raise BankError(
            "A payment instruction must contain at least one credit line.",
            code="empty_instruction",
            status_code=422,
        )
    if len(raw_lines) > MAX_LINES:
        raise BankError(
            f"A payment file may not exceed {MAX_LINES} lines.",
            code="instruction_too_large",
            status_code=422,
        )

    lines: list[dict[str, str]] = []
    summed = Decimal("0.00")
    for index, item in enumerate(raw_lines):
        if not isinstance(item, dict):
            raise BankError(
                f"Credit line {index} is not an object.",
                code="field_invalid",
                status_code=422,
            )
        amount = _amount(item.get("amount"), field_name=f"lines[{index}].amount")
        if amount <= 0:
            raise BankError(
                f"Credit line {index} must be positive.",
                code="field_invalid",
                status_code=422,
            )
        summed += amount
        # The account arrives masked, which is why this simulator can record a
        # payment but could never make one -- exactly the point of it being
        # outside the trust boundary.
        lines.append(
            {
                "employee_ref": str(item.get("employee_ref") or "")[:40],
                "beneficiary_name": str(item.get("beneficiary_name") or "")[:100],
                "bank_name": str(item.get("bank_name") or "")[:80],
                "account_masked": str(item.get("account_masked") or "")[:24],
                "amount": f"{amount:.2f}",
            }
        )

    line_count = body.get("line_count")
    if not isinstance(line_count, int) or isinstance(line_count, bool):
        raise BankError(
            "line_count is required.", code="field_required", status_code=422
        )
    if line_count != len(lines):
        raise BankError(
            "line_count does not match the number of credit lines.",
            code="line_count_mismatch",
            status_code=422,
        )
    if summed != total_amount:
        raise BankError(
            "The credit lines do not add up to the stated total.",
            code="total_mismatch",
            status_code=422,
        )

    value_date = body.get("value_date")
    value_date = str(value_date)[:10] if value_date else None
    originator = str(body.get("originator") or "")[:120] or None

    normalised = {
        "batch_reference": batch_reference,
        "currency": currency,
        "total_amount": f"{total_amount:.2f}",
        "line_count": len(lines),
        "value_date": value_date,
        "originator": originator,
        "lines": lines,
    }

    failed = bool(body.get("force_failure"))
    instruction = ReceivedInstruction(
        reference=ledger().new_reference(value_date),
        batch_reference=batch_reference,
        status="failed" if failed else "successful",
        currency=currency,
        total_amount=f"{total_amount:.2f}",
        line_count=len(lines),
        originator=originator,
        value_date=value_date,
        received_at=utcnow().isoformat(),
        message=(
            "Simulated downstream failure: the instruction was received but not "
            "settled."
            if failed
            else "Credit instruction accepted for settlement."
        ),
        payload_sha256=_digest(normalised),
        lines=tuple(lines),
    )

    stored, created = ledger().record(instruction)
    return jsonify(stored.receipt()), 201 if created else 200


@bp.get("/payments/<reference>")
def payment_status(reference: str):
    _check_token("X-Bank-Token", "BANK_CHANNEL_TOKEN")
    stored = ledger().by_reference(reference)
    if stored is None:
        raise BankError(
            "No payment instruction with that reference.",
            code="unknown_reference",
            status_code=404,
        )
    return jsonify(stored.summary()), 200


@admin_bp.get("/instructions")
def list_instructions():
    """The bank_admin view: what arrived, not how it was calculated."""
    _check_token("X-Bank-Admin-Token", "BANK_ADMIN_TOKEN")
    instructions = ledger().all()
    return (
        jsonify(
            {
                "bank_code": current_app.config["BANK_CODE"],
                "bank_name": current_app.config["BANK_NAME"],
                "count": len(instructions),
                "instructions": [item.summary() for item in instructions],
            }
        ),
        200,
    )
