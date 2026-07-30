-- Bind an approval signature to a signer, not merely to a key.
--
-- Until now this service verified the HR Checker's signature against the public
-- key carried *in the evidence bundle*. That proves the bundle is internally
-- consistent and unaltered in transit, but not that the key belongs to the
-- person named in signer_user_id: a caller holding SERVICE_TOKEN could present
-- a self-consistent bundle signed with a key of their own and have it accepted.
-- tests/test_decryption_boundary.py recorded that as an xfail.
--
-- This table is the fix. The application API registers each signer's public key
-- when the signer creates or rotates it, and decrypt_batch now refuses any key
-- it cannot attribute to the named signer.
--
-- Residual risk, stated plainly: a fully compromised API could register a rogue
-- key here. What this removes is the weaker attack -- direct access to this
-- service with a stolen service token but no ability to authenticate as a user.

BEGIN;

CREATE TABLE IF NOT EXISTS bank_authorised_signer (
    id                 SERIAL PRIMARY KEY,
    signer_user_id     INTEGER      NOT NULL,
    username           VARCHAR(50)  NOT NULL,
    role_code          VARCHAR(40)  NOT NULL,
    public_key_spki    BYTEA        NOT NULL,
    key_fingerprint    VARCHAR(64)  NOT NULL,
    status             VARCHAR(20)  NOT NULL DEFAULT 'active',
    registered_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),
    revoked_at         TIMESTAMPTZ,
    note               TEXT,

    CONSTRAINT ck_signer_status CHECK (status IN ('active', 'revoked'))
);

-- One active key per signer. A rotation revokes the previous row rather than
-- overwriting it, so a batch signed under the old key stays attributable.
CREATE UNIQUE INDEX IF NOT EXISTS uq_signer_active
    ON bank_authorised_signer (signer_user_id)
    WHERE status = 'active';

CREATE INDEX IF NOT EXISTS ix_signer_fingerprint
    ON bank_authorised_signer (key_fingerprint);

COMMIT;
