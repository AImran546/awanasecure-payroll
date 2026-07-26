"""Run the complete payroll cycle once and return everything it produced.

Shared by the end-to-end tests and the benchmark so that "the workflow works"
and "the workflow takes N milliseconds" are statements about the same code path.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from awana_common.payroll import PayrollCalculation, calculate_payroll

from tests.harness.client import (
    ApiError,
    FinanceWorkflow,
    HrWorkflow,
    PortalClient,
    SignedBatch,
    unwrap,
)
from tests.harness.data import SyntheticEmployee, build_inputs

ACCOUNTS = {
    "system_administrator": "sysadmin",
    "hr_maker": "hr.maker",
    "hr_checker": "hr.checker",
    "hr_manager": "hr.manager",
    "finance_maker": "finance.maker",
    "finance_checker": "finance.checker",
    "finance_approver": "finance.approver",
}


def password() -> str:
    value = os.environ.get("SEED_DEFAULT_PASSWORD", "").strip()
    if not value:
        raise RuntimeError("SEED_DEFAULT_PASSWORD is not set; run scripts/seed.py")
    return value


def passphrase() -> str:
    value = os.environ.get("SEED_SIGNING_PASSPHRASE", "").strip()
    if not value:
        raise RuntimeError("SEED_SIGNING_PASSPHRASE is not set; run scripts/seed.py")
    return value


def sign_in(role: str) -> PortalClient:
    client = PortalClient()
    client.login(ACCOUNTS[role], password())
    return client


@dataclass
class Session:
    """Six signed-in portal sessions, one per role that touches a batch."""

    hr_maker: PortalClient
    hr_checker: PortalClient
    hr_manager: PortalClient
    finance_maker: PortalClient
    finance_checker: PortalClient
    finance_approver: PortalClient

    @classmethod
    def open(cls) -> "Session":
        return cls(
            hr_maker=sign_in("hr_maker"),
            hr_checker=sign_in("hr_checker"),
            hr_manager=sign_in("hr_manager"),
            finance_maker=sign_in("finance_maker"),
            finance_checker=sign_in("finance_checker"),
            finance_approver=sign_in("finance_approver"),
        )

    def close(self) -> None:
        for client in (
            self.hr_maker,
            self.hr_checker,
            self.hr_manager,
            self.finance_maker,
            self.finance_checker,
            self.finance_approver,
        ):
            try:
                client.logout()
            except Exception:  # noqa: BLE001 - teardown must not mask a failure
                pass


@dataclass
class WalkthroughResult:
    batch: dict[str, Any]
    calculations: list[PayrollCalculation]
    signed: SignedBatch
    control_total: Decimal
    review: dict[str, Any] = field(default_factory=dict)
    decryption: dict[str, Any] = field(default_factory=dict)
    release: dict[str, Any] = field(default_factory=dict)
    payslips: dict[str, Any] = field(default_factory=dict)


def list_employees(hr_maker: PortalClient) -> list[dict[str, Any]]:
    """Every active employee, following the page/per_page pagination."""
    items: list[dict[str, Any]] = []
    page = 1
    while True:
        listing = hr_maker.get(
            "/api/v1/employees",
            params={"active": "true", "page": page, "per_page": 100},
        )
        items.extend(listing.get("items", []))
        if page >= int(listing.get("pages", 1)):
            break
        page += 1
    return items


def ensure_employees(hr_maker: PortalClient, needed: int) -> list[dict[str, Any]]:
    items = list_employees(hr_maker)
    for index in range(len(items), needed):
        try:
            hr_maker.post(
                "/api/v1/employees",
                {
                    "employee_no": f"BEN-{5000 + index:04d}",
                    "name": f"Benchmark Employee {index + 1:03d}",
                    "ic_number": _synthetic_ic(1000 + index),
                    "position": "Operations Executive",
                    "department": "Operations",
                    "email": f"bench{index + 1:03d}@masawana.example",
                    "bank_name": "Maybank",
                    "bank_account_number": f"{5140000000 + index:012d}",
                    "hrdf_applicable": index % 7 != 0,
                },
            )
        except ApiError as error:
            # A duplicate employee number is fine on a rerun; anything else
            # means the roster silently stopped growing, which would look like
            # a capacity limit rather than the bug it is.
            if error.code not in {
                "constraint_violated",
                "conflict",
                "record_exists",
                "employee_exists",
            }:
                raise RuntimeError(
                    f"could not create employee {index}: {error.code} {error.args[0]}"
                ) from error
    items = list_employees(hr_maker)
    if len(items) < needed:
        raise RuntimeError(f"only {len(items)} employees available, needed {needed}")
    return items[:needed]


def _synthetic_ic(index: int) -> str:
    """A well-formed but invented NRIC, injective in ``index``.

    The final group alone is unique for index < 9000, which matters: the
    employee table has a UNIQUE constraint on ic_number and a colliding
    generator silently caps the roster instead of failing loudly.
    """
    year = 80 + (index % 20)
    month = (index // 20) % 12 + 1
    day = (index // 240) % 28 + 1
    return f"{year:02d}{month:02d}{day:02d}-14-{1000 + index % 9000:04d}"


def allocate_period(client: PortalClient, *, start_year: int = 2028) -> tuple[int, int]:
    """Finds a payroll period with no live batch.

    The schema carries a partial unique index on (period_year, period_month)
    for any batch that is not voided or rejected. That is exactly right for
    production and inconvenient for a suite that reruns, so rather than weaken
    the constraint for tests, pick the next free period.
    """
    taken: set[tuple[int, int]] = set()
    offset = 0
    while True:
        listing = client.get(
            "/api/v1/payroll/batches", params={"limit": 200, "offset": offset}
        )
        page = listing.get("batches") or listing.get("items") or []
        for item in page:
            if item.get("status") in {"voided", "rejected"}:
                continue
            taken.add((int(item["period_year"]), int(item["period_month"])))
        if len(page) < 200:
            break
        offset += 200
    for offset in range(12 * 40):
        year = start_year + offset // 12
        month = (offset % 12) + 1
        if (year, month) not in taken:
            return year, month
    raise RuntimeError("no free payroll period left; reset the database")


def settle_period_inputs(
    hr_manager: PortalClient,
    year: int,
    month: int,
    hr_maker: PortalClient | None = None,
) -> None:
    """Clear the FR3 gate by driving anything still in flight to a decision.

    A draft belongs to the HR Maker, so it is submitted with the maker's
    session and then approved with the manager's -- the same two people the
    workflow requires, not a shortcut around them.
    """
    readiness = hr_manager.get(
        "/api/v1/operational/readiness", params={"year": year, "month": month}
    )
    if readiness.get("ready"):
        return

    if hr_maker is not None:
        for kind in ("attendance", "leave", "claims", "overtime"):
            listing = hr_maker.get(
                f"/api/v1/operational/{kind}",
                params={"year": year, "month": month, "status": "draft", "limit": 200},
            )
            for item in listing.get("items", []):
                hr_maker.post(f"/api/v1/operational/{kind}/{item['id']}/submit", {})

    for kind in ("attendance", "leave", "claims", "overtime"):
        listing = hr_manager.get(
            f"/api/v1/operational/{kind}",
            params={"year": year, "month": month, "status": "submitted", "limit": 200},
        )
        for item in listing.get("items", []):
            hr_manager.post(
                f"/api/v1/operational/{kind}/{item['id']}/approve",
                {"manager_comment": "Approved during the automated walkthrough."},
            )


def run(
    *,
    year: int,
    month: int,
    employee_count: int,
    session: Session | None = None,
    seed: int | None = None,
) -> WalkthroughResult:
    """Draft -> signed -> computed -> Finance -> decrypted -> paid."""
    owned = session is None
    session = session or Session.open()
    try:
        roster = ensure_employees(session.hr_maker, employee_count)
        settle_period_inputs(session.hr_manager, year, month, session.hr_maker)

        employees = [
            SyntheticEmployee(
                employee_id=int(item["id"]),
                employee_no=item["employee_no"],
                name=item["name"],
            )
            for item in roster
        ]
        rows = build_inputs(employees, seed=seed or (20260710 + employee_count))
        calculations = [calculate_payroll(row) for row in rows]
        control_total = sum((row.net_pay for row in calculations), Decimal("0.00"))

        hr = HrWorkflow(session.hr_maker, session.hr_checker)
        batch = hr.create_batch(
            year=year, month=month, budget=(control_total * Decimal("1.25"))
        )
        batch_uid = batch["batch_uid"]

        hr.submit_for_check(batch_uid, [row.employee_id for row in calculations])
        batch = unwrap(
            session.hr_maker.get(f"/api/v1/payroll/batches/{batch_uid}"), "batch"
        )

        signed = hr.verify_and_sign(
            batch, calculations, signing_passphrase=passphrase()
        )

        finance = FinanceWorkflow(
            session.finance_maker, session.finance_checker, session.finance_approver
        )
        review = finance.review(session.finance_maker, batch_uid)
        finance.maker_review(batch_uid)
        finance.checker_approve(batch_uid)
        finance.approver_authorise(batch_uid)
        decryption = finance.decrypt(batch_uid)
        release = finance.release(batch_uid)
        payslips = finance.payslips(batch_uid)

        return WalkthroughResult(
            batch=unwrap(
                session.hr_maker.get(f"/api/v1/payroll/batches/{batch_uid}"), "batch"
            ),
            calculations=calculations,
            signed=signed,
            control_total=control_total,
            review=review,
            decryption=decryption,
            release=release,
            payslips=payslips,
        )
    finally:
        if owned:
            session.close()
