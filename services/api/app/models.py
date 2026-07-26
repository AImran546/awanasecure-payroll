"""Normalised PostgreSQL schema for the AwanaSecure payroll application.

Hard rules encoded here (report sections 4.5 and NFR1):

  * There is no plaintext salary column anywhere. Salary exists only as CKKS
    ciphertext in ``payroll_line.packed_components_ct`` / ``net_pay_ct`` and as
    the encrypted batch aggregate ``payroll_batch.aggregate_total_ct``.
  * ``payroll_batch.signed_control_total`` is the one permitted plaintext
    monetary value. It is a batch-level aggregate, it is explicitly authorised
    by Table 4.9, and it is covered by the HR Checker's signature.
  * ``audit_log`` is append-only and hash-chained; the migration installs rules
    that make UPDATE and DELETE fail at the database level.
"""

from __future__ import annotations

import enum
from datetime import datetime, timezone

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    Numeric,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


def utcnow() -> datetime:
    return datetime.now(tz=timezone.utc)


TS = DateTime(timezone=True)
MONEY = Numeric(12, 2)


class RoleCode(str, enum.Enum):
    SYSTEM_ADMINISTRATOR = "system_administrator"
    HR_MAKER = "hr_maker"
    HR_CHECKER = "hr_checker"
    HR_MANAGER = "hr_manager"
    FINANCE_MAKER = "finance_maker"
    FINANCE_CHECKER = "finance_checker"
    FINANCE_APPROVER = "finance_approver"
    BANK_ADMIN = "bank_admin"


#: The seven in-application roles of Table 4.1. ``bank_admin`` is deliberately
#: excluded: the external bank sits outside the company trust boundary and
#: authenticates against the bank simulator, not against this application.
APPLICATION_ROLES = tuple(
    code for code in RoleCode if code is not RoleCode.BANK_ADMIN
)


class BatchStatus(str, enum.Enum):
    DRAFT = "draft"
    PENDING_HR_CHECK = "pending_hr_check"
    SIGNED = "signed"
    COMPUTED = "computed"
    PENDING_FINANCE_MAKER = "pending_finance_maker"
    PENDING_FINANCE_CHECKER = "pending_finance_checker"
    PENDING_FINANCE_APPROVER = "pending_finance_approver"
    APPROVED_FOR_RELEASE = "approved_for_release"
    DECRYPTED = "decrypted"
    PAID = "paid"
    REJECTED = "rejected"
    VOIDED = "voided"


#: A signed batch is immutable. Anything at or beyond SIGNED may only be
#: corrected through void-and-replace (FR8).
IMMUTABLE_STATUSES = frozenset(
    {
        BatchStatus.SIGNED,
        BatchStatus.COMPUTED,
        BatchStatus.PENDING_FINANCE_MAKER,
        BatchStatus.PENDING_FINANCE_CHECKER,
        BatchStatus.PENDING_FINANCE_APPROVER,
        BatchStatus.APPROVED_FOR_RELEASE,
        BatchStatus.DECRYPTED,
        BatchStatus.PAID,
        BatchStatus.REJECTED,
        BatchStatus.VOIDED,
    }
)

TERMINAL_STATUSES = frozenset(
    {BatchStatus.PAID, BatchStatus.VOIDED, BatchStatus.REJECTED}
)


class InputStatus(str, enum.Enum):
    DRAFT = "draft"
    SUBMITTED = "submitted"
    APPROVED = "approved"
    REJECTED = "rejected"


class SignatureStage(str, enum.Enum):
    HR_VERIFICATION = "hr_verification"
    FINANCE_MAKER_REVIEW = "finance_maker_review"
    FINANCE_CHECKER_APPROVAL = "finance_checker_approval"
    FINANCE_APPROVER_AUTHORISATION = "finance_approver_authorisation"


class KeyStatus(str, enum.Enum):
    ACTIVE = "active"
    RETIRED = "retired"
    REVOKED = "revoked"


class PaymentState(str, enum.Enum):
    SUBMITTED = "submitted"
    SUCCESSFUL = "successful"
    FAILED = "failed"
    REJECTED = "rejected"


# --------------------------------------------------------------------------
# Identity and access
# --------------------------------------------------------------------------


class Role(Base):
    __tablename__ = "role"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(80), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    sees_plaintext: Mapped[str] = mapped_column(String(60), nullable=False, default="no")

    users: Mapped[list["AppUser"]] = relationship(back_populates="role")


class AppUser(Base):
    __tablename__ = "app_user"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(50), unique=True, nullable=False)
    email: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role_id: Mapped[int] = mapped_column(
        ForeignKey("role.id", ondelete="RESTRICT"), nullable=False
    )
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    failed_login_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(TS)
    last_login_at: Mapped[datetime | None] = mapped_column(TS)
    password_changed_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )

    # ECDSA P-256 approval key. The private half is stored wrapped under a
    # signing passphrase the server never receives; see awana_common.signing.
    signing_public_key: Mapped[bytes | None] = mapped_column(LargeBinary)
    signing_key_wrapped: Mapped[bytes | None] = mapped_column(LargeBinary)
    signing_key_salt: Mapped[bytes | None] = mapped_column(LargeBinary)
    signing_key_iterations: Mapped[int | None] = mapped_column(Integer)
    signing_algorithm: Mapped[str | None] = mapped_column(String(40))

    created_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now(), onupdate=utcnow
    )
    version_id: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    role: Mapped[Role] = relationship(back_populates="users")

    __mapper_args__ = {"version_id_col": version_id}

    @property
    def role_code(self) -> str:
        return self.role.code


class RefreshToken(Base):
    __tablename__ = "refresh_token"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("app_user.id", ondelete="CASCADE"), nullable=False, index=True
    )
    jti: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    issued_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(TS, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(TS)
    replaced_by_jti: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(255))
    ip_address: Mapped[str | None] = mapped_column(String(64))


class StepUpAuthentication(Base):
    """Proof that a signer re-authenticated moments before a sensitive action.

    Required by FR6 before Verify & Sign and by FR10 before the Finance
    Approver authorises decryption. Single use, short lived, bound to one batch
    and one action so it cannot be replayed against a different one.
    """

    __tablename__ = "step_up_authentication"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(
        ForeignKey("app_user.id", ondelete="CASCADE"), nullable=False, index=True
    )
    batch_id: Mapped[int | None] = mapped_column(
        ForeignKey("payroll_batch.id", ondelete="CASCADE")
    )
    action: Mapped[str] = mapped_column(String(60), nullable=False)
    nonce: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(TS, nullable=False)
    consumed_at: Mapped[datetime | None] = mapped_column(TS)


# --------------------------------------------------------------------------
# Employees and operational inputs
# --------------------------------------------------------------------------


class Employee(Base):
    __tablename__ = "employee"
    __table_args__ = (
        CheckConstraint(
            "char_length(employee_no) BETWEEN 3 AND 30", name="ck_employee_no_length"
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    employee_no: Mapped[str] = mapped_column(String(30), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    ic_number: Mapped[str] = mapped_column(String(14), unique=True, nullable=False)
    position: Mapped[str] = mapped_column(String(100), nullable=False)
    department: Mapped[str] = mapped_column(String(100), nullable=False)
    email: Mapped[str | None] = mapped_column(String(120))
    date_joined: Mapped[datetime | None] = mapped_column(Date)

    bank_name: Mapped[str | None] = mapped_column(String(80))
    # AES-256-GCM sealed bank account identifier (FR2). Never a plaintext column.
    bank_account_ct: Mapped[bytes | None] = mapped_column(LargeBinary)
    bank_account_last4: Mapped[str | None] = mapped_column(String(4))

    hrdf_applicable: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    deactivated_at: Mapped[datetime | None] = mapped_column(TS)

    created_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now(), onupdate=utcnow
    )
    version_id: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    __mapper_args__ = {"version_id_col": version_id}


class _OperationalInputMixin:
    """Shared lifecycle for the four operational input types (FR3)."""

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    period_year: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    period_month: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=InputStatus.DRAFT.value
    )
    manager_comment: Mapped[str | None] = mapped_column(Text)
    submitted_at: Mapped[datetime | None] = mapped_column(TS)
    decided_at: Mapped[datetime | None] = mapped_column(TS)
    created_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now(), onupdate=utcnow
    )


def _status_check(table: str) -> CheckConstraint:
    allowed = ", ".join(f"'{item.value}'" for item in InputStatus)
    return CheckConstraint(f"status IN ({allowed})", name=f"ck_{table}_status")


def _period_check(table: str) -> tuple[CheckConstraint, CheckConstraint]:
    return (
        CheckConstraint("period_month BETWEEN 1 AND 12", name=f"ck_{table}_month"),
        CheckConstraint("period_year BETWEEN 2000 AND 2999", name=f"ck_{table}_year"),
    )


class AttendanceRecord(_OperationalInputMixin, Base):
    __tablename__ = "attendance_record"
    __table_args__ = (
        _status_check("attendance"),
        *_period_check("attendance"),
        CheckConstraint("days_present >= 0", name="ck_attendance_days_present"),
        CheckConstraint("days_absent >= 0", name="ck_attendance_days_absent"),
        UniqueConstraint(
            "employee_id", "period_year", "period_month", name="uq_attendance_period"
        ),
        Index("ix_attendance_period", "period_year", "period_month", "status"),
    )

    employee_id: Mapped[int] = mapped_column(
        ForeignKey("employee.id", ondelete="RESTRICT"), nullable=False
    )
    days_present: Mapped[float] = mapped_column(Numeric(5, 2), nullable=False, default=0)
    days_absent: Mapped[float] = mapped_column(Numeric(5, 2), nullable=False, default=0)
    remarks: Mapped[str | None] = mapped_column(Text)
    submitted_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    decided_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )


class LeaveRequest(_OperationalInputMixin, Base):
    __tablename__ = "leave_request"
    __table_args__ = (
        _status_check("leave"),
        *_period_check("leave"),
        CheckConstraint("days > 0", name="ck_leave_days_positive"),
        CheckConstraint("end_date >= start_date", name="ck_leave_dates"),
        Index("ix_leave_period", "period_year", "period_month", "status"),
    )

    employee_id: Mapped[int] = mapped_column(
        ForeignKey("employee.id", ondelete="RESTRICT"), nullable=False
    )
    leave_type: Mapped[str] = mapped_column(String(40), nullable=False)
    start_date: Mapped[datetime] = mapped_column(Date, nullable=False)
    end_date: Mapped[datetime] = mapped_column(Date, nullable=False)
    days: Mapped[float] = mapped_column(Numeric(5, 2), nullable=False)
    unpaid: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    reason: Mapped[str | None] = mapped_column(Text)
    submitted_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    decided_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )


class ClaimRequest(_OperationalInputMixin, Base):
    """Expense reimbursement.

    The amount is stored in plaintext. Section 4.4.4 of the report places
    claims in the operational-input scope, outside CKKS processing, and the HR
    Manager must be able to review the figure to approve it. It is a
    reimbursement rather than a salary component, it is access controlled, and
    once it enters payroll it is only ever transmitted inside the packed
    ciphertext. This exception is recorded in docs/security-architecture.md.
    """

    __tablename__ = "claim_request"
    __table_args__ = (
        _status_check("claim"),
        *_period_check("claim"),
        CheckConstraint("amount > 0", name="ck_claim_amount_positive"),
        Index("ix_claim_period", "period_year", "period_month", "status"),
    )

    employee_id: Mapped[int] = mapped_column(
        ForeignKey("employee.id", ondelete="RESTRICT"), nullable=False
    )
    claim_type: Mapped[str] = mapped_column(String(40), nullable=False)
    amount: Mapped[float] = mapped_column(MONEY, nullable=False)
    incurred_on: Mapped[datetime | None] = mapped_column(Date)
    description: Mapped[str | None] = mapped_column(Text)
    receipt_reference: Mapped[str | None] = mapped_column(String(80))
    submitted_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    decided_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )


class OvertimeRecord(_OperationalInputMixin, Base):
    __tablename__ = "overtime_record"
    __table_args__ = (
        _status_check("overtime"),
        *_period_check("overtime"),
        CheckConstraint("hours > 0", name="ck_overtime_hours_positive"),
        CheckConstraint(
            "multiplier IN (1.5, 2.0, 3.0)", name="ck_overtime_multiplier"
        ),
        Index("ix_overtime_period", "period_year", "period_month", "status"),
    )

    employee_id: Mapped[int] = mapped_column(
        ForeignKey("employee.id", ondelete="RESTRICT"), nullable=False
    )
    work_date: Mapped[datetime] = mapped_column(Date, nullable=False)
    hours: Mapped[float] = mapped_column(Numeric(6, 2), nullable=False)
    multiplier: Mapped[float] = mapped_column(Numeric(4, 2), nullable=False)
    justification: Mapped[str | None] = mapped_column(Text)
    submitted_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    decided_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )


# --------------------------------------------------------------------------
# Key metadata
# --------------------------------------------------------------------------


class KeyVersion(Base):
    """Key *metadata* only. The CKKS secret key is never in this database."""

    __tablename__ = "key_version"
    __table_args__ = (
        CheckConstraint(
            "status IN ('active', 'retired', 'revoked')", name="ck_key_version_status"
        ),
        Index(
            "uq_key_version_single_active",
            "status",
            unique=True,
            postgresql_where="status = 'active'",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key_version_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    public_key_fingerprint: Mapped[str] = mapped_column(String(255), nullable=False)
    context_fingerprint: Mapped[str] = mapped_column(String(255), nullable=False)
    evaluation_key_ref: Mapped[str] = mapped_column(String(255), nullable=False)
    params_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    packing_version: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(
        String(30), nullable=False, default=KeyStatus.ACTIVE.value
    )
    created_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )
    retired_at: Mapped[datetime | None] = mapped_column(TS)
    rotated_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    notes: Mapped[str | None] = mapped_column(Text)


# --------------------------------------------------------------------------
# Payroll
# --------------------------------------------------------------------------


class PayrollBatch(Base):
    __tablename__ = "payroll_batch"
    __table_args__ = (
        CheckConstraint(
            "status IN ("
            + ", ".join(f"'{item.value}'" for item in BatchStatus)
            + ")",
            name="ck_payroll_batch_status",
        ),
        CheckConstraint("period_month BETWEEN 1 AND 12", name="ck_batch_month"),
        CheckConstraint("period_year BETWEEN 2000 AND 2999", name="ck_batch_year"),
        CheckConstraint("employee_count >= 0", name="ck_batch_employee_count"),
        CheckConstraint(
            "maker_user_id IS NULL OR checker_user_id IS NULL "
            "OR maker_user_id <> checker_user_id",
            name="ck_batch_maker_checker_distinct",
        ),
        CheckConstraint(
            "finance_maker_user_id IS NULL OR finance_checker_user_id IS NULL "
            "OR finance_maker_user_id <> finance_checker_user_id",
            name="ck_batch_finance_maker_checker_distinct",
        ),
        Index(
            "uq_batch_open_period",
            "period_year",
            "period_month",
            unique=True,
            postgresql_where="status NOT IN ('voided', 'rejected')",
        ),
        Index("ix_batch_status", "status"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    batch_uid: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    period_year: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    period_month: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    key_version_id: Mapped[int] = mapped_column(
        ForeignKey("key_version.id", ondelete="RESTRICT"), nullable=False
    )
    packing_version: Mapped[str] = mapped_column(String(40), nullable=False)
    status: Mapped[str] = mapped_column(
        String(30), nullable=False, default=BatchStatus.DRAFT.value
    )

    employee_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    budget_amount: Mapped[float | None] = mapped_column(MONEY)

    # SHA-256 over the canonical concatenation of every line ciphertext.
    ciphertext_hash: Mapped[str | None] = mapped_column(String(64))
    # The single authorised plaintext aggregate (Table 4.9).
    signed_control_total: Mapped[float | None] = mapped_column(MONEY)
    # CKKS-encrypted aggregate produced by the HE engine.
    aggregate_total_ct: Mapped[bytes | None] = mapped_column(LargeBinary)
    aggregate_total_sha256: Mapped[str | None] = mapped_column(String(64))

    supersedes_batch_id: Mapped[int | None] = mapped_column(
        ForeignKey("payroll_batch.id", ondelete="SET NULL")
    )
    superseded_by_batch_id: Mapped[int | None] = mapped_column(
        ForeignKey("payroll_batch.id", ondelete="SET NULL")
    )
    void_reason: Mapped[str | None] = mapped_column(Text)
    rejection_reason: Mapped[str | None] = mapped_column(Text)

    maker_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    checker_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    finance_maker_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    finance_checker_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    finance_approver_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    rejected_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )

    created_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )
    submitted_at: Mapped[datetime | None] = mapped_column(TS)
    signed_at: Mapped[datetime | None] = mapped_column(TS)
    computed_at: Mapped[datetime | None] = mapped_column(TS)
    finance_maker_at: Mapped[datetime | None] = mapped_column(TS)
    finance_checker_at: Mapped[datetime | None] = mapped_column(TS)
    approved_at: Mapped[datetime | None] = mapped_column(TS)
    decrypted_at: Mapped[datetime | None] = mapped_column(TS)
    paid_at: Mapped[datetime | None] = mapped_column(TS)
    rejected_at: Mapped[datetime | None] = mapped_column(TS)
    voided_at: Mapped[datetime | None] = mapped_column(TS)
    updated_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now(), onupdate=utcnow
    )
    version_id: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    __mapper_args__ = {"version_id_col": version_id}

    lines: Mapped[list["PayrollLine"]] = relationship(
        back_populates="batch",
        cascade="all, delete-orphan",
        order_by="PayrollLine.line_index",
    )
    signatures: Mapped[list["BatchSignature"]] = relationship(
        back_populates="batch", cascade="all, delete-orphan"
    )
    documents: Mapped[list["BatchDocument"]] = relationship(
        back_populates="batch", cascade="all, delete-orphan"
    )
    key_version: Mapped[KeyVersion] = relationship()

    @property
    def is_immutable(self) -> bool:
        return BatchStatus(self.status) in IMMUTABLE_STATUSES


class PayrollLine(Base):
    __tablename__ = "payroll_line"
    __table_args__ = (
        UniqueConstraint("batch_id", "employee_id", name="uq_line_batch_employee"),
        UniqueConstraint("batch_id", "line_index", name="uq_line_batch_index"),
        Index("ix_line_batch", "batch_id"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    batch_id: Mapped[int] = mapped_column(
        ForeignKey("payroll_batch.id", ondelete="CASCADE"), nullable=False
    )
    employee_id: Mapped[int] = mapped_column(
        ForeignKey("employee.id", ondelete="RESTRICT"), nullable=False
    )
    line_index: Mapped[int] = mapped_column(Integer, nullable=False)

    # The only place an employee salary figure exists in this database.
    packed_components_ct: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    packed_components_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    packed_components_bytes: Mapped[int] = mapped_column(Integer, nullable=False)

    net_pay_ct: Mapped[bytes | None] = mapped_column(LargeBinary)
    net_pay_sha256: Mapped[str | None] = mapped_column(String(64))
    net_pay_bytes: Mapped[int | None] = mapped_column(Integer)

    superseded_by_line_id: Mapped[int | None] = mapped_column(
        ForeignKey("payroll_line.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )

    batch: Mapped[PayrollBatch] = relationship(back_populates="lines")
    employee: Mapped[Employee] = relationship()


class BatchSignature(Base):
    __tablename__ = "batch_signature"
    __table_args__ = (
        UniqueConstraint("batch_id", "stage", name="uq_signature_batch_stage"),
        CheckConstraint(
            "stage IN ("
            + ", ".join(f"'{item.value}'" for item in SignatureStage)
            + ")",
            name="ck_signature_stage",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    batch_id: Mapped[int] = mapped_column(
        ForeignKey("payroll_batch.id", ondelete="CASCADE"), nullable=False
    )
    signer_user_id: Mapped[int] = mapped_column(
        ForeignKey("app_user.id", ondelete="RESTRICT"), nullable=False
    )
    signer_role: Mapped[str] = mapped_column(String(40), nullable=False)
    stage: Mapped[str] = mapped_column(String(40), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(40), nullable=False)
    canonical_payload: Mapped[dict] = mapped_column(JSONB, nullable=False)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    signature_value: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    signer_public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    verified_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )
    created_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )

    batch: Mapped[PayrollBatch] = relationship(back_populates="signatures")
    signer: Mapped[AppUser] = relationship()


class BatchDocument(Base):
    """Supporting-document metadata reviewed by Finance (FR9).

    Finance sees the metadata, never a salary figure.
    """

    __tablename__ = "batch_document"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    batch_id: Mapped[int] = mapped_column(
        ForeignKey("payroll_batch.id", ondelete="CASCADE"), nullable=False
    )
    document_type: Mapped[str] = mapped_column(String(40), nullable=False)
    filename: Mapped[str] = mapped_column(String(200), nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    note: Mapped[str | None] = mapped_column(Text)
    uploaded_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    uploaded_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )

    batch: Mapped[PayrollBatch] = relationship(back_populates="documents")


class HeComputation(Base):
    """Evidence that the homomorphic stage ran, and how long it took (NFR4)."""

    __tablename__ = "he_computation"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    batch_id: Mapped[int] = mapped_column(
        ForeignKey("payroll_batch.id", ondelete="CASCADE"), nullable=False, index=True
    )
    key_version_id: Mapped[int] = mapped_column(
        ForeignKey("key_version.id", ondelete="RESTRICT"), nullable=False
    )
    engine: Mapped[str] = mapped_column(String(80), nullable=False)
    line_count: Mapped[int] = mapped_column(Integer, nullable=False)
    evaluate_ms: Mapped[float] = mapped_column(Numeric(12, 3), nullable=False)
    aggregate_ms: Mapped[float] = mapped_column(Numeric(12, 3), nullable=False)
    total_ms: Mapped[float] = mapped_column(Numeric(12, 3), nullable=False)
    ciphertext_bytes_in: Mapped[int] = mapped_column(BigInteger, nullable=False)
    ciphertext_bytes_out: Mapped[int] = mapped_column(BigInteger, nullable=False)
    operations: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )


class PaymentStatus(Base):
    __tablename__ = "payment_status"
    __table_args__ = (
        CheckConstraint(
            "status IN ("
            + ", ".join(f"'{item.value}'" for item in PaymentState)
            + ")",
            name="ck_payment_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    batch_id: Mapped[int] = mapped_column(
        ForeignKey("payroll_batch.id", ondelete="CASCADE"), nullable=False, index=True
    )
    aggregate_amount: Mapped[float] = mapped_column(MONEY, nullable=False)
    payment_reference: Mapped[str] = mapped_column(
        String(100), unique=True, nullable=False
    )
    status: Mapped[str] = mapped_column(String(30), nullable=False)
    bank_message: Mapped[str | None] = mapped_column(Text)
    released_by_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    submitted_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )
    settled_at: Mapped[datetime | None] = mapped_column(TS)
    created_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )


class AuditLog(Base):
    """Append-only, hash-chained security and workflow journal (NFR3).

    ``entry_hash = SHA256(canonical(prev_hash, seq, actor, action, ...))`` so a
    later edit to any row breaks every hash after it. The migration adds
    PostgreSQL rules that reject UPDATE and DELETE outright, so tamper evidence
    does not rely on application discipline alone.
    """

    __tablename__ = "audit_log"
    __table_args__ = (
        Index("ix_audit_batch", "batch_id"),
        Index("ix_audit_created", "created_at"),
        Index("ix_audit_action", "action"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    seq: Mapped[int] = mapped_column(BigInteger, unique=True, nullable=False)
    batch_id: Mapped[int | None] = mapped_column(
        ForeignKey("payroll_batch.id", ondelete="SET NULL")
    )
    actor_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    actor_username: Mapped[str | None] = mapped_column(String(50))
    actor_role: Mapped[str | None] = mapped_column(String(40))
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    entity_type: Mapped[str | None] = mapped_column(String(40))
    entity_id: Mapped[str | None] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(20), nullable=False, default="success")
    detail: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    request_id: Mapped[str | None] = mapped_column(String(64))
    ip_address: Mapped[str | None] = mapped_column(String(64))
    user_agent: Mapped[str | None] = mapped_column(String(255))
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )
