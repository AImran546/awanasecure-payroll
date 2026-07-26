#!/usr/bin/env python
"""Synthetic seed data for the AwanaSecure prototype.

Creates the seven application users of Table 4.1, a synthetic Mas Awana
headcount and a period's worth of approved operational inputs, so that a fresh
checkout can run the whole Maker -> Checker -> Finance -> Decryption -> Paid
walkthrough immediately.

Everything here is invented. No real person, IC number or bank account appears
in this file, and no salary figure is written to the database: salary is entered
in the HR browser and leaves it as ciphertext.

    python scripts/seed.py [--employees 10] [--period 2026-07] [--reset]
"""

from __future__ import annotations

import argparse
import os
import random
import sys
from datetime import date, timedelta
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "common"))

try:
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env", override=False)
except ImportError:  # pragma: no cover
    pass

from sqlalchemy import create_engine, delete, select  # noqa: E402
from sqlalchemy.orm import Session  # noqa: E402

from app.models import (  # noqa: E402
    AppUser,
    AttendanceRecord,
    ClaimRequest,
    Employee,
    InputStatus,
    LeaveRequest,
    OvertimeRecord,
    Role,
    RoleCode,
)
from app.security import hash_password  # noqa: E402
from awana_common.envelope import EnvelopeCipher  # noqa: E402
from awana_common.signing import generate_signing_key, wrap_signing_key  # noqa: E402

# Seeded deterministically so a demo is reproducible run to run.
RNG = random.Random(20260710)

USERS = [
    ("sysadmin", "Rohana binti Salleh", RoleCode.SYSTEM_ADMINISTRATOR, False),
    ("hr.maker", "Nur Aini binti Mahmud", RoleCode.HR_MAKER, True),
    ("hr.checker", "Faris bin Zakaria", RoleCode.HR_CHECKER, True),
    ("hr.manager", "Siti Hawa binti Omar", RoleCode.HR_MANAGER, False),
    ("finance.maker", "Daniel Wong Kah Wai", RoleCode.FINANCE_MAKER, True),
    ("finance.checker", "Priya a/p Ganesan", RoleCode.FINANCE_CHECKER, True),
    ("finance.approver", "Hafiz bin Rahman", RoleCode.FINANCE_APPROVER, True),
]

FIRST_NAMES = [
    "Maya", "Farid", "Aisyah", "Danial", "Lim Wei", "Tan Mei", "Kavitha",
    "Zulkifli", "Nadia", "Chong Kah", "Suresh", "Amirah", "Haziq", "Yusof",
    "Melissa", "Ravi", "Sharifah", "Iqbal", "Chin Yee", "Nabila",
]
LAST_NAMES = [
    "binti Hassan", "bin Ismail", "binti Rahim", "bin Yusof", "Jian", "Ling",
    "a/p Murugan", "bin Osman", "binti Kadir", "Wai", "a/l Krishnan",
    "binti Zaidi", "bin Latif", "bin Abdullah", "Fernandez", "a/l Raman",
    "binti Syed", "bin Karim", "Hoon", "binti Rosli",
]
DEPARTMENTS = [
    ("Operations", ["Operations Executive", "Project Coordinator", "Logistics Officer"]),
    ("Finance", ["Finance Analyst", "Accounts Executive"]),
    ("Human Resources", ["HR Executive", "Talent Partner"]),
    ("Technology", ["Systems Engineer", "Software Engineer", "Support Engineer"]),
    ("Business Development", ["Account Manager", "Sales Executive"]),
]
BANKS = ["Maybank", "CIMB Bank", "Public Bank", "RHB Bank", "Bank Islam"]


def synthetic_ic(index: int) -> str:
    """A well-formed but invented NRIC. State code 14 = Wilayah Persekutuan."""
    year = 85 + (index % 15)
    month = (index % 12) + 1
    day = (index % 27) + 1
    serial = 1000 + (index * 137) % 8999
    return f"{year:02d}{month:02d}{day:02d}-14-{serial:04d}"


def require_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        print(
            f"{name} is not set. Run `python scripts/generate_secrets.py --write` first.",
            file=sys.stderr,
        )
        raise SystemExit(1)
    return value


def seed_users(session: Session, password: str, passphrase: str) -> dict[str, AppUser]:
    roles = {role.code: role for role in session.execute(select(Role)).scalars()}
    missing = {code.value for _, _, code, _ in USERS} - set(roles)
    if missing:
        print(
            f"Roles missing from the database: {sorted(missing)}. Run migrations first.",
            file=sys.stderr,
        )
        raise SystemExit(1)

    created: dict[str, AppUser] = {}
    for username, full_name, role_code, needs_signing_key in USERS:
        user = session.execute(
            select(AppUser).where(AppUser.username == username)
        ).scalar_one_or_none()
        if user is None:
            user = AppUser(
                username=username,
                email=f"{username}@masawana.example",
                full_name=full_name,
                password_hash=hash_password(password),
                role_id=roles[role_code.value].id,
                active=True,
            )
            session.add(user)
        else:
            user.password_hash = hash_password(password)
            user.full_name = full_name
            user.role_id = roles[role_code.value].id
            user.active = True
            user.failed_login_count = 0
            user.locked_until = None

        if needs_signing_key:
            private_der, _ = generate_signing_key()
            bundle = wrap_signing_key(private_der, passphrase)
            for field, value in bundle.as_record().items():
                setattr(user, field, value)

        session.flush()
        created[username] = user
    return created


def seed_employees(session: Session, cipher: EnvelopeCipher, count: int) -> list[Employee]:
    existing = set(session.execute(select(Employee.employee_no)).scalars())
    employees: list[Employee] = list(
        session.execute(select(Employee).order_by(Employee.id)).scalars()
    )
    start = len(employees)

    for index in range(start, count):
        employee_no = f"MAS-{4001 + index:04d}"
        if employee_no in existing:
            continue
        department, positions = DEPARTMENTS[index % len(DEPARTMENTS)]
        account_number = f"{RNG.randrange(10**11, 10**12)}"
        employee = Employee(
            employee_no=employee_no,
            name=f"{FIRST_NAMES[index % len(FIRST_NAMES)]} {LAST_NAMES[index % len(LAST_NAMES)]}",
            ic_number=synthetic_ic(index),
            position=positions[index % len(positions)],
            department=department,
            email=f"staff{index + 1:03d}@masawana.example",
            date_joined=date(2019, 1, 1) + timedelta(days=index * 47),
            bank_name=BANKS[index % len(BANKS)],
            bank_account_ct=cipher.seal(
                account_number.encode("utf-8"),
                context=f"employee-bank/{employee_no}",
            ),
            bank_account_last4=account_number[-4:],
            hrdf_applicable=index % 7 != 0,
            active=True,
        )
        session.add(employee)
        employees.append(employee)
    session.flush()
    return employees


def seed_operational_inputs(
    session: Session,
    employees: list[Employee],
    *,
    year: int,
    month: int,
    approver_id: int,
    maker_id: int,
) -> dict[str, int]:
    """Approved inputs for the period, so payroll may proceed (FR3 gate)."""
    for model in (AttendanceRecord, OvertimeRecord, ClaimRequest, LeaveRequest):
        session.execute(
            delete(model).where(
                model.period_year == year, model.period_month == month
            )
        )

    counts = {"attendance": 0, "overtime": 0, "claims": 0, "leave": 0}
    approved = InputStatus.APPROVED.value
    period_start = date(year, month, 1)

    for index, employee in enumerate(employees):
        absent = Decimal("1.00") if index % 9 == 0 else Decimal("0.00")
        session.add(
            AttendanceRecord(
                employee_id=employee.id,
                period_year=year,
                period_month=month,
                days_present=Decimal("26.00") - absent,
                days_absent=absent,
                remarks="Imported from the attendance terminal.",
                status=approved,
                submitted_by_user_id=maker_id,
                decided_by_user_id=approver_id,
                manager_comment="Verified against the terminal export.",
            )
        )
        counts["attendance"] += 1

        if index % 3 == 0:
            hours = Decimal(str(round(RNG.uniform(3, 14), 2)))
            multiplier = Decimal(RNG.choice(["1.50", "2.00", "3.00"]))
            session.add(
                OvertimeRecord(
                    employee_id=employee.id,
                    period_year=year,
                    period_month=month,
                    work_date=period_start + timedelta(days=RNG.randrange(0, 27)),
                    hours=hours,
                    multiplier=multiplier,
                    justification="Month-end close support.",
                    status=approved,
                    submitted_by_user_id=maker_id,
                    decided_by_user_id=approver_id,
                    manager_comment="Approved: within the departmental overtime budget.",
                )
            )
            counts["overtime"] += 1

        if index % 4 == 1:
            session.add(
                ClaimRequest(
                    employee_id=employee.id,
                    period_year=year,
                    period_month=month,
                    claim_type=RNG.choice(["Travel", "Mileage", "Client entertainment"]),
                    amount=Decimal(str(round(RNG.uniform(80, 620), 2))),
                    incurred_on=period_start + timedelta(days=RNG.randrange(0, 27)),
                    description="Client site visit.",
                    receipt_reference=f"RCPT-{year}{month:02d}-{index:03d}",
                    status=approved,
                    submitted_by_user_id=maker_id,
                    decided_by_user_id=approver_id,
                    manager_comment="Receipt sighted.",
                )
            )
            counts["claims"] += 1

        if index % 6 == 2:
            start_day = period_start + timedelta(days=RNG.randrange(0, 20))
            days = RNG.choice([1, 2])
            session.add(
                LeaveRequest(
                    employee_id=employee.id,
                    period_year=year,
                    period_month=month,
                    leave_type=RNG.choice(["Annual", "Unpaid", "Emergency"]),
                    start_date=start_day,
                    end_date=start_day + timedelta(days=days - 1),
                    days=Decimal(days),
                    unpaid=index % 12 == 2,
                    reason="Family commitment.",
                    status=approved,
                    submitted_by_user_id=maker_id,
                    decided_by_user_id=approver_id,
                    manager_comment="Cover arranged.",
                )
            )
            counts["leave"] += 1

    session.flush()
    return counts


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--employees", type=int, default=None)
    parser.add_argument("--period", default="2026-07", help="YYYY-MM")
    parser.add_argument(
        "--reset",
        action="store_true",
        help="delete employees and operational inputs before seeding",
    )
    args = parser.parse_args()

    year, month = (int(part) for part in args.period.split("-", 1))
    count = args.employees or int(os.environ.get("SEED_EMPLOYEE_COUNT", "10"))

    database_url = require_env("DATABASE_URL")
    password = require_env("SEED_DEFAULT_PASSWORD")
    passphrase = require_env("SEED_SIGNING_PASSPHRASE")
    cipher = EnvelopeCipher.from_base64(require_env("FIELD_ENCRYPTION_KEY"))

    engine = create_engine(database_url, future=True)
    with Session(engine, future=True) as session:
        if args.reset:
            for model in (
                AttendanceRecord,
                OvertimeRecord,
                ClaimRequest,
                LeaveRequest,
            ):
                session.execute(delete(model))
            session.execute(delete(Employee))
            session.flush()

        users = seed_users(session, password, passphrase)
        employees = seed_employees(session, cipher, count)
        counts = seed_operational_inputs(
            session,
            employees,
            year=year,
            month=month,
            approver_id=users["hr.manager"].id,
            maker_id=users["hr.maker"].id,
        )
        session.commit()

    print("Seeded the AwanaSecure prototype.")
    print(f"  users              : {len(USERS)} (one per Table 4.1 role)")
    print(f"  employees          : {len(employees)}")
    print(f"  operational inputs : {counts} for {year}-{month:02d}, all approved")
    print()
    print("Sign in with any of:")
    for username, full_name, role_code, _ in USERS:
        print(f"  {username:<18} {role_code.value:<22} {full_name}")
    print()
    print(f"  password           : {password}")
    print(f"  signing passphrase : {passphrase}   (HR Checker and Finance signers)")
    print()
    print("No salary value was written. Salary is entered in the HR browser and")
    print("leaves it only as CKKS ciphertext.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
