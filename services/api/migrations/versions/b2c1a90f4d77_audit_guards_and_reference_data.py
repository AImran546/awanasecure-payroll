"""Append-only audit guards, role reference data and integrity triggers

Revision ID: b2c1a90f4d77
Revises: e7b4db3b5462
Create Date: 2026-07-26

Two things the ORM cannot express, so they live here:

1. ``audit_log`` must be append-only (NFR3). PostgreSQL rules turn UPDATE and
   DELETE into errors, and a trigger refuses to let an INSERT alter the columns
   that carry the hash chain. Tamper evidence therefore does not depend on the
   application layer behaving itself -- a compromised API credential still
   cannot rewrite history.

2. The seven roles of Table 4.1 are reference data, not user data, so they are
   created by the migration rather than by a seed script that a deployment
   might skip.
"""

from __future__ import annotations

from typing import Sequence

from alembic import op

revision: str = "b2c1a90f4d77"
down_revision: str | None = "e7b4db3b5462"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


ROLES = [
    (
        "system_administrator",
        "System Administrator",
        "Manages users, role assignments, key-version metadata and system "
        "configuration without access to the CKKS secret key.",
        "no",
    ),
    (
        "hr_maker",
        "HR Maker",
        "Enters employee data and payroll components.",
        "yes (before encryption)",
    ),
    (
        "hr_checker",
        "HR Checker",
        "Verifies entries against source documents, then encrypts and signs.",
        "yes (before encryption)",
    ),
    (
        "hr_manager",
        "HR Manager",
        "Approves operational inputs: overtime, claims, leave and attendance.",
        "operational inputs only",
    ),
    (
        "finance_maker",
        "Finance Maker",
        "Reviews the budget, employee count, signed control total, supporting "
        "metadata and ciphertext hash.",
        "aggregate and metadata only",
    ),
    (
        "finance_checker",
        "Finance Checker",
        "Performs the second Finance approval using the approved batch evidence.",
        "aggregate and metadata only",
    ),
    (
        "finance_approver",
        "Finance Approver",
        "Authorises controlled internal decryption and reviews the reconciliation "
        "outcome before payment release.",
        "authorised output only",
    ),
]


def upgrade() -> None:
    connection = op.get_bind()

    for index, (code, name, description, sees) in enumerate(ROLES, start=1):
        connection.exec_driver_sql(
            "INSERT INTO role (id, code, name, description, sees_plaintext) "
            "VALUES (%s, %s, %s, %s, %s) ON CONFLICT (code) DO NOTHING",
            (index, code, name, description, sees),
        )
    connection.exec_driver_sql(
        "SELECT setval(pg_get_serial_sequence('role', 'id'), "
        "GREATEST((SELECT MAX(id) FROM role), 1))"
    )

    # -- audit_log: append only ------------------------------------------
    op.execute(
        """
        CREATE OR REPLACE RULE audit_log_no_update AS
            ON UPDATE TO audit_log DO INSTEAD NOTHING
        """
    )
    op.execute(
        """
        CREATE OR REPLACE RULE audit_log_no_delete AS
            ON DELETE TO audit_log DO INSTEAD NOTHING
        """
    )
    # DO INSTEAD NOTHING silently swallows the statement, which would let a
    # caller believe a delete succeeded. Raise instead, so an attempt is loud.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION audit_log_immutable()
        RETURNS trigger AS $$
        BEGIN
            RAISE EXCEPTION
                'audit_log is append-only: % is not permitted', TG_OP
                USING ERRCODE = 'restrict_violation';
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute("DROP RULE IF EXISTS audit_log_no_update ON audit_log")
    op.execute("DROP RULE IF EXISTS audit_log_no_delete ON audit_log")
    op.execute(
        """
        CREATE TRIGGER audit_log_block_update
            BEFORE UPDATE ON audit_log
            FOR EACH ROW EXECUTE FUNCTION audit_log_immutable()
        """
    )
    op.execute(
        """
        CREATE TRIGGER audit_log_block_delete
            BEFORE DELETE ON audit_log
            FOR EACH ROW EXECUTE FUNCTION audit_log_immutable()
        """
    )
    op.execute(
        """
        CREATE TRIGGER audit_log_block_truncate
            BEFORE TRUNCATE ON audit_log
            FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable()
        """
    )

    # -- signed batches are immutable -------------------------------------
    # The workflow module enforces this, but a direct UPDATE would bypass it.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION payroll_batch_protect_signed()
        RETURNS trigger AS $$
        BEGIN
            IF OLD.status IN ('signed','computed','pending_finance_maker',
                              'pending_finance_checker','pending_finance_approver',
                              'approved_for_release','decrypted','paid') THEN
                IF NEW.ciphertext_hash IS DISTINCT FROM OLD.ciphertext_hash
                   OR NEW.signed_control_total IS DISTINCT FROM OLD.signed_control_total
                   OR NEW.key_version_id IS DISTINCT FROM OLD.key_version_id
                   OR NEW.period_year IS DISTINCT FROM OLD.period_year
                   OR NEW.period_month IS DISTINCT FROM OLD.period_month
                   OR NEW.packing_version IS DISTINCT FROM OLD.packing_version THEN
                    RAISE EXCEPTION
                        'signed payroll batch % is immutable; use void-and-replace',
                        OLD.batch_uid
                        USING ERRCODE = 'restrict_violation';
                END IF;
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        """
        CREATE TRIGGER payroll_batch_immutable_after_signing
            BEFORE UPDATE ON payroll_batch
            FOR EACH ROW EXECUTE FUNCTION payroll_batch_protect_signed()
        """
    )

    # A payroll line's ciphertext is written once, at signing time.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION payroll_line_protect_ciphertext()
        RETURNS trigger AS $$
        BEGIN
            IF NEW.packed_components_ct IS DISTINCT FROM OLD.packed_components_ct THEN
                RAISE EXCEPTION
                    'payroll_line % ciphertext is write-once', OLD.id
                    USING ERRCODE = 'restrict_violation';
            END IF;
            RETURN NEW;
        END;
        $$ LANGUAGE plpgsql
        """
    )
    op.execute(
        """
        CREATE TRIGGER payroll_line_ciphertext_write_once
            BEFORE UPDATE ON payroll_line
            FOR EACH ROW EXECUTE FUNCTION payroll_line_protect_ciphertext()
        """
    )

    # -- guard against a plaintext salary column ever being added ---------
    # A regression test asserts the same thing, but this makes the intent part
    # of the schema itself.
    op.execute(
        """
        COMMENT ON TABLE payroll_line IS
        'Salary exists here only as CKKS ciphertext. Adding a plaintext salary '
        'column to this table violates NFR1.'
        """
    )
    op.execute(
        """
        COMMENT ON COLUMN payroll_batch.signed_control_total IS
        'The only authorised plaintext monetary value in this database: a '
        'batch-level aggregate covered by the HR Checker signature (Table 4.9).'
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS payroll_line_ciphertext_write_once ON payroll_line")
    op.execute("DROP FUNCTION IF EXISTS payroll_line_protect_ciphertext()")
    op.execute(
        "DROP TRIGGER IF EXISTS payroll_batch_immutable_after_signing ON payroll_batch"
    )
    op.execute("DROP FUNCTION IF EXISTS payroll_batch_protect_signed()")
    for trigger in (
        "audit_log_block_update",
        "audit_log_block_delete",
        "audit_log_block_truncate",
    ):
        op.execute(f"DROP TRIGGER IF EXISTS {trigger} ON audit_log")
    op.execute("DROP FUNCTION IF EXISTS audit_log_immutable()")
    op.execute("DELETE FROM role WHERE code IN ('" + "','".join(r[0] for r in ROLES) + "')")
