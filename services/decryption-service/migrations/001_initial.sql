-- awana_bank: schema for the Finance Decryption Service.
--
-- This database belongs to the decryption boundary and is NOT the application
-- database. It holds:
--   * CKKS key material, with the secret key present only as AES-256-GCM
--     ciphertext sealed under BANK_KEK (which lives in the environment, never
--     here) and bound to the context string 'ckks-secret/<key_version_uid>';
--   * the decrypted payslips of authorised batches, which is the authorised
--     output of FR10;
--   * the evidence trail for every decrypt attempt, accepted or refused.
--
-- Run once against a fresh database:
--   psql "$DATABASE_URL" -f migrations/001_initial.sql

BEGIN;

CREATE TABLE IF NOT EXISTS bank_key_version (
    id                     SERIAL PRIMARY KEY,
    key_version_uid        VARCHAR(64)  NOT NULL UNIQUE,
    status                 VARCHAR(20)  NOT NULL DEFAULT 'active',
    packing_version        VARCHAR(40)  NOT NULL,

    poly_modulus_degree    INTEGER      NOT NULL,
    scale_bits             INTEGER      NOT NULL,
    coeff_modulus_bits     JSONB        NOT NULL DEFAULT '[]'::jsonb,
    slot_count             INTEGER      NOT NULL,

    params_sha256          VARCHAR(64)  NOT NULL,
    context_fingerprint    VARCHAR(64)  NOT NULL,
    public_key_fingerprint VARCHAR(64)  NOT NULL,

    params_blob            BYTEA        NOT NULL,
    public_key_blob        BYTEA        NOT NULL,
    relin_keys_blob        BYTEA,
    galois_keys_blob       BYTEA,

    -- Sealed, never plaintext. There is no code path in the service that
    -- serialises this column outward; see app/keystore.py.
    secret_key_sealed      BYTEA        NOT NULL,
    sealed_sha256          VARCHAR(64)  NOT NULL,
    kek_context            VARCHAR(120) NOT NULL,

    created_by             VARCHAR(80),
    notes                  TEXT,
    created_at             TIMESTAMPTZ  NOT NULL DEFAULT now(),
    retired_at             TIMESTAMPTZ,

    CONSTRAINT ck_bank_key_version_status
        CHECK (status IN ('active', 'retired', 'revoked'))
);

-- At most one active version at a time. Retired rows stay forever: report
-- section 4.4.1 requires historical batches to remain decryptable, so a
-- DELETE here would destroy records the company must be able to reproduce.
CREATE UNIQUE INDEX IF NOT EXISTS uq_bank_key_version_single_active
    ON bank_key_version (status) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS bank_key_event (
    id              SERIAL PRIMARY KEY,
    key_version_id  INTEGER REFERENCES bank_key_version (id) ON DELETE SET NULL,
    key_version_uid VARCHAR(64) NOT NULL,
    event           VARCHAR(40) NOT NULL,
    actor           VARCHAR(80) NOT NULL,
    reason          TEXT,
    detail          JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS ix_bank_key_event_uid
    ON bank_key_event (key_version_uid);

CREATE TABLE IF NOT EXISTS bank_decryption_event (
    id                   SERIAL PRIMARY KEY,
    batch_uid            VARCHAR(40) NOT NULL,
    key_version_uid      VARCHAR(64),
    packing_version      VARCHAR(40),
    outcome              VARCHAR(20) NOT NULL,
    error_code           VARCHAR(60),
    line_count           INTEGER     NOT NULL DEFAULT 0,
    ciphertext_hash      VARCHAR(64),

    signed_control_total NUMERIC(14, 2),
    decrypted_total      NUMERIC(20, 6),
    delta                NUMERIC(20, 6),
    tolerance            NUMERIC(20, 6),
    reconciled           BOOLEAN,
    reconcile_reason     TEXT,

    requested_by         VARCHAR(80),
    duration_ms          NUMERIC(12, 3),
    detail               JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT ck_bank_decryption_outcome
        CHECK (outcome IN ('accepted', 'rejected'))
);

CREATE INDEX IF NOT EXISTS ix_bank_decryption_batch
    ON bank_decryption_event (batch_uid);
CREATE INDEX IF NOT EXISTS ix_bank_decryption_created
    ON bank_decryption_event (created_at);

CREATE TABLE IF NOT EXISTS bank_payslip (
    id                     SERIAL PRIMARY KEY,
    batch_uid              VARCHAR(40) NOT NULL,
    employee_id            INTEGER     NOT NULL,
    employee_no            VARCHAR(30),
    employee_name          VARCHAR(100),
    department             VARCHAR(100),
    position               VARCHAR(100),
    period_year            SMALLINT    NOT NULL,
    period_month           SMALLINT    NOT NULL,
    key_version_uid        VARCHAR(64) NOT NULL,
    packing_version        VARCHAR(40) NOT NULL,

    basic                  NUMERIC(14, 2) NOT NULL DEFAULT 0,
    allowance              NUMERIC(14, 2) NOT NULL DEFAULT 0,
    bonus                  NUMERIC(14, 2) NOT NULL DEFAULT 0,
    overtime_pay           NUMERIC(14, 2) NOT NULL DEFAULT 0,
    claim                  NUMERIC(14, 2) NOT NULL DEFAULT 0,
    unpaid_leave_deduction NUMERIC(14, 2) NOT NULL DEFAULT 0,
    employee_epf           NUMERIC(14, 2) NOT NULL DEFAULT 0,
    employee_socso         NUMERIC(14, 2) NOT NULL DEFAULT 0,
    employee_eis           NUMERIC(14, 2) NOT NULL DEFAULT 0,
    pcb                    NUMERIC(14, 2) NOT NULL DEFAULT 0,
    zakat                  NUMERIC(14, 2) NOT NULL DEFAULT 0,
    other_deduction        NUMERIC(14, 2) NOT NULL DEFAULT 0,
    employer_epf           NUMERIC(14, 2) NOT NULL DEFAULT 0,
    employer_socso         NUMERIC(14, 2) NOT NULL DEFAULT 0,
    employer_eis           NUMERIC(14, 2) NOT NULL DEFAULT 0,
    hrdf_levy              NUMERIC(14, 2) NOT NULL DEFAULT 0,

    gross_pay              NUMERIC(14, 2) NOT NULL DEFAULT 0,
    total_deductions       NUMERIC(14, 2) NOT NULL DEFAULT 0,
    net_pay                NUMERIC(14, 2) NOT NULL DEFAULT 0,
    employer_contributions NUMERIC(14, 2) NOT NULL DEFAULT 0,
    employer_cost          NUMERIC(14, 2) NOT NULL DEFAULT 0,

    bank_name              VARCHAR(80),
    bank_account_last4     VARCHAR(4),
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT uq_bank_payslip_line UNIQUE (batch_uid, employee_id)
);

CREATE INDEX IF NOT EXISTS ix_bank_payslip_batch ON bank_payslip (batch_uid);

CREATE TABLE IF NOT EXISTS bank_payment_instruction (
    id             SERIAL PRIMARY KEY,
    batch_uid      VARCHAR(40) NOT NULL UNIQUE,
    bank_reference VARCHAR(64) NOT NULL UNIQUE,
    status         VARCHAR(20) NOT NULL,
    currency       VARCHAR(3)  NOT NULL DEFAULT 'MYR',
    total_amount   NUMERIC(14, 2) NOT NULL,
    line_count     INTEGER     NOT NULL,
    value_date     DATE,
    payload_sha256 VARCHAR(64) NOT NULL,
    bank_message   TEXT,
    authorised_by  VARCHAR(80),
    submitted_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    released_at    TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT ck_bank_instruction_status
        CHECK (status IN ('successful', 'failed'))
);

COMMIT;
