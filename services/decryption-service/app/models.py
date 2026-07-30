"""Schema for ``awana_bank``, the Finance Decryption Service's own database.

This database is inside the decryption boundary, so unlike the application
database it *may* hold plaintext salary figures: ``bank_payslip`` is the
authorised output of FR10 and exists precisely so that Finance can issue
payslips after an approved decryption.

What it must never hold is the CKKS secret key in usable form.
``bank_key_version.secret_key_sealed`` is AES-256-GCM ciphertext bound to the
context string ``ckks-secret/<key_version_uid>`` under ``BANK_KEK``, which lives
in the environment and never in this database. Losing a database dump therefore
costs the payslips of decrypted batches, not the ability to decrypt every batch
ever encrypted.

Retired key versions are kept forever. Report section 4.4.1 requires historical
batches to stay decryptable after a rotation, so a delete here would destroy
records the company is obliged to be able to reproduce.
"""

from __future__ import annotations

import enum
from datetime import date, datetime, timezone

from sqlalchemy import (
    JSON,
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
    create_engine,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import (
    DeclarativeBase,
    Mapped,
    Session,
    mapped_column,
    scoped_session,
    sessionmaker,
)


class Base(DeclarativeBase):
    pass


def utcnow() -> datetime:
    return datetime.now(tz=timezone.utc)


TS = DateTime(timezone=True)
MONEY = Numeric(14, 2)
#: Six decimal places so the residual CKKS approximation error stays visible in
#: the evidence rather than being rounded away before anyone can inspect it.
SIGNAL = Numeric(20, 6)
JSON_COL = JSON().with_variant(JSONB(), "postgresql")


class KeyStatus(str, enum.Enum):
    ACTIVE = "active"
    RETIRED = "retired"
    REVOKED = "revoked"


class DecryptionOutcome(str, enum.Enum):
    ACCEPTED = "accepted"
    REJECTED = "rejected"


class PaymentState(str, enum.Enum):
    SUCCESSFUL = "successful"
    FAILED = "failed"


#: The 16 packed CKKS slots of the build contract, in slot order. Kept as a
#: module constant so the ORM columns and the report builders cannot drift.
COMPONENT_COLUMNS: tuple[tuple[str, str], ...] = (
    ("basic", "basic"),
    ("allowance", "allowance"),
    ("bonus", "bonus"),
    ("overtimePay", "overtime_pay"),
    ("claim", "claim"),
    ("unpaidLeaveDeduction", "unpaid_leave_deduction"),
    ("employeeEpf", "employee_epf"),
    ("employeeSocso", "employee_socso"),
    ("employeeEis", "employee_eis"),
    ("pcb", "pcb"),
    ("zakat", "zakat"),
    ("otherDeduction", "other_deduction"),
    ("employerEpf", "employer_epf"),
    ("employerSocso", "employer_socso"),
    ("employerEis", "employer_eis"),
    ("hrdfLevy", "hrdf_levy"),
)


class BankKeyVersion(Base):
    """One CKKS context and its key set.

    ``params_blob`` / ``public_key_blob`` / ``relin_keys_blob`` /
    ``galois_keys_blob`` are publishable: the HE engine and the HR browser need
    them to encrypt and to evaluate. ``secret_key_sealed`` is not, and no
    serialiser in this service reads it -- ``app.keystore`` unseals it into a
    short-lived SEAL worker and nowhere else.
    """

    __tablename__ = "bank_key_version"
    __table_args__ = (
        CheckConstraint(
            "status IN ('active', 'retired', 'revoked')",
            name="ck_bank_key_version_status",
        ),
        Index(
            "uq_bank_key_version_single_active",
            "status",
            unique=True,
            postgresql_where="status = 'active'",
            sqlite_where="status = 'active'",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key_version_uid: Mapped[str] = mapped_column(
        String(64), unique=True, nullable=False
    )
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=KeyStatus.ACTIVE.value
    )
    packing_version: Mapped[str] = mapped_column(String(40), nullable=False)

    poly_modulus_degree: Mapped[int] = mapped_column(Integer, nullable=False)
    scale_bits: Mapped[int] = mapped_column(Integer, nullable=False)
    coeff_modulus_bits: Mapped[list] = mapped_column(
        JSON_COL, nullable=False, default=list
    )
    slot_count: Mapped[int] = mapped_column(Integer, nullable=False)

    params_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    context_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    public_key_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)

    params_blob: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    public_key_blob: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    relin_keys_blob: Mapped[bytes | None] = mapped_column(LargeBinary)
    galois_keys_blob: Mapped[bytes | None] = mapped_column(LargeBinary)

    secret_key_sealed: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    #: Digest of the *sealed* blob, so tampering with the row is detectable
    #: without ever hashing the key itself.
    sealed_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    kek_context: Mapped[str] = mapped_column(String(120), nullable=False)

    created_by: Mapped[str | None] = mapped_column(String(80))
    notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )
    retired_at: Mapped[datetime | None] = mapped_column(TS)

    @property
    def is_active(self) -> bool:
        return self.status == KeyStatus.ACTIVE.value


class BankKeyEvent(Base):
    """Lifecycle journal for key material (generated, activated, retired)."""

    __tablename__ = "bank_key_event"
    __table_args__ = (Index("ix_bank_key_event_uid", "key_version_uid"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    key_version_id: Mapped[int | None] = mapped_column(
        ForeignKey("bank_key_version.id", ondelete="SET NULL")
    )
    key_version_uid: Mapped[str] = mapped_column(String(64), nullable=False)
    event: Mapped[str] = mapped_column(String(40), nullable=False)
    actor: Mapped[str] = mapped_column(String(80), nullable=False)
    reason: Mapped[str | None] = mapped_column(Text)
    detail: Mapped[dict] = mapped_column(JSON_COL, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )


class BankDecryptionEvent(Base):
    """Evidence for every decrypt attempt, accepted or refused.

    A refusal is recorded before the secret key is touched, which is what makes
    "the bundle failed verification" an auditable statement rather than a log
    line that may or may not have been written.
    """

    __tablename__ = "bank_decryption_event"
    __table_args__ = (
        CheckConstraint(
            "outcome IN ('accepted', 'rejected')", name="ck_bank_decryption_outcome"
        ),
        Index("ix_bank_decryption_batch", "batch_uid"),
        Index("ix_bank_decryption_created", "created_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    batch_uid: Mapped[str] = mapped_column(String(40), nullable=False)
    key_version_uid: Mapped[str | None] = mapped_column(String(64))
    packing_version: Mapped[str | None] = mapped_column(String(40))
    outcome: Mapped[str] = mapped_column(String(20), nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(60))
    line_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    ciphertext_hash: Mapped[str | None] = mapped_column(String(64))

    signed_control_total: Mapped[float | None] = mapped_column(MONEY)
    decrypted_total: Mapped[float | None] = mapped_column(SIGNAL)
    delta: Mapped[float | None] = mapped_column(SIGNAL)
    tolerance: Mapped[float | None] = mapped_column(SIGNAL)
    reconciled: Mapped[bool | None] = mapped_column(Boolean)
    reconcile_reason: Mapped[str | None] = mapped_column(Text)

    requested_by: Mapped[str | None] = mapped_column(String(80))
    duration_ms: Mapped[float | None] = mapped_column(Numeric(12, 3))
    detail: Mapped[dict] = mapped_column(JSON_COL, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )


class BankAuthorisedSigner(Base):
    """Public keys this service will accept an approval signature from.

    Verifying a signature against a key supplied in the same request only shows
    that the request is self-consistent. Attributing that key to a named signer
    is what makes "signed by the HR Checker" mean anything here, so the key has
    to have been registered in advance, through the API, by someone who
    authenticated as that user.

    A rotation revokes the old row rather than overwriting it: a batch signed
    under a previous key must stay attributable for the retention period.
    """

    __tablename__ = "bank_authorised_signer"
    __table_args__ = (
        CheckConstraint("status IN ('active', 'revoked')", name="ck_signer_status"),
        Index(
            "uq_signer_active",
            "signer_user_id",
            unique=True,
            postgresql_where="status = 'active'",
        ),
        Index("ix_signer_fingerprint", "key_fingerprint"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    signer_user_id: Mapped[int] = mapped_column(Integer, nullable=False)
    username: Mapped[str] = mapped_column(String(50), nullable=False)
    role_code: Mapped[str] = mapped_column(String(40), nullable=False)
    public_key_spki: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    key_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="active")
    registered_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )
    revoked_at: Mapped[datetime | None] = mapped_column(TS)
    note: Mapped[str | None] = mapped_column(Text)


class BankPayslip(Base):
    """A decrypted payroll line. Authorised plaintext, inside the boundary."""

    __tablename__ = "bank_payslip"
    __table_args__ = (
        UniqueConstraint("batch_uid", "employee_id", name="uq_bank_payslip_line"),
        Index("ix_bank_payslip_batch", "batch_uid"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    batch_uid: Mapped[str] = mapped_column(String(40), nullable=False)
    employee_id: Mapped[int] = mapped_column(Integer, nullable=False)
    employee_no: Mapped[str | None] = mapped_column(String(30))
    employee_name: Mapped[str | None] = mapped_column(String(100))
    department: Mapped[str | None] = mapped_column(String(100))
    position: Mapped[str | None] = mapped_column(String(100))
    period_year: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    period_month: Mapped[int] = mapped_column(SmallInteger, nullable=False)
    key_version_uid: Mapped[str] = mapped_column(String(64), nullable=False)
    packing_version: Mapped[str] = mapped_column(String(40), nullable=False)

    basic: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)
    allowance: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)
    bonus: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)
    overtime_pay: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)
    claim: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)
    unpaid_leave_deduction: Mapped[float] = mapped_column(
        MONEY, nullable=False, default=0
    )
    employee_epf: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)
    employee_socso: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)
    employee_eis: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)
    pcb: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)
    zakat: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)
    other_deduction: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)
    employer_epf: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)
    employer_socso: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)
    employer_eis: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)
    hrdf_levy: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)

    gross_pay: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)
    total_deductions: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)
    net_pay: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)
    employer_contributions: Mapped[float] = mapped_column(
        MONEY, nullable=False, default=0
    )
    employer_cost: Mapped[float] = mapped_column(MONEY, nullable=False, default=0)

    bank_name: Mapped[str | None] = mapped_column(String(80))
    bank_account_last4: Mapped[str | None] = mapped_column(String(4))

    created_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )


class BankPaymentInstruction(Base):
    """The payment file handed to the external bank, and what it answered."""

    __tablename__ = "bank_payment_instruction"
    __table_args__ = (
        CheckConstraint(
            "status IN ('successful', 'failed')", name="ck_bank_instruction_status"
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    batch_uid: Mapped[str] = mapped_column(String(40), unique=True, nullable=False)
    bank_reference: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    currency: Mapped[str] = mapped_column(String(3), nullable=False, default="MYR")
    total_amount: Mapped[float] = mapped_column(MONEY, nullable=False)
    line_count: Mapped[int] = mapped_column(Integer, nullable=False)
    value_date: Mapped[date | None] = mapped_column(Date)
    payload_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    bank_message: Mapped[str | None] = mapped_column(Text)
    authorised_by: Mapped[str | None] = mapped_column(String(80))
    submitted_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )
    released_at: Mapped[datetime | None] = mapped_column(TS)
    created_at: Mapped[datetime] = mapped_column(
        TS, nullable=False, server_default=func.now()
    )


# --------------------------------------------------------------------------
# Engine and session registry
#
# This service is small enough that a separate extensions module would be one
# indirection for one object; the database module owns the database handle.
# --------------------------------------------------------------------------

_engine = None
SessionLocal: scoped_session[Session] | None = None


def init_engine(database_url: str, *, echo: bool = False):
    global _engine, SessionLocal
    options: dict[str, object] = {"echo": echo, "future": True}
    if not database_url.startswith("sqlite"):
        # SQLite's dialects reject the server-side pool arguments outright.
        options.update(pool_pre_ping=True, pool_size=5, max_overflow=10)
    _engine = create_engine(database_url, **options)
    SessionLocal = scoped_session(
        sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False, future=True)
    )
    return _engine


def get_engine():
    if _engine is None:
        raise RuntimeError("init_engine() has not been called.")
    return _engine


def db_session() -> Session:
    """Request-scoped session; one transaction per request."""
    from flask import g

    if SessionLocal is None:
        raise RuntimeError("init_engine() has not been called.")
    if "db_session" not in g:
        g.db_session = SessionLocal()
    return g.db_session


def shutdown_session(exception: BaseException | None = None) -> None:
    from flask import g

    session = g.pop("db_session", None)
    if session is None:
        return
    try:
        if exception is not None:
            session.rollback()
    finally:
        session.close()
        if SessionLocal is not None:
            SessionLocal.remove()


def create_all() -> None:
    """Creates the schema. Production uses migrations/001_initial.sql."""
    Base.metadata.create_all(get_engine())
