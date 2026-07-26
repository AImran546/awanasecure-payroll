#!/bin/sh
# Runs once, on first start of the postgres container.
#
# The Finance Decryption Service gets its own database and its own login role.
# A fully compromised application API still cannot read the sealed CKKS secret
# key at rest, because its credential has no rights inside awana_bank.
set -eu

BANK_DB="${BANK_POSTGRES_DB:-awana_bank}"
BANK_ROLE="${BANK_POSTGRES_USER:-awana_bank}"
BANK_PASSWORD="${BANK_POSTGRES_PASSWORD:-$POSTGRES_PASSWORD}"
TEST_DB="${TEST_POSTGRES_DB:-awana_payroll_test}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<SQL
CREATE ROLE ${BANK_ROLE} LOGIN PASSWORD '${BANK_PASSWORD}';
SQL

createdb --username "$POSTGRES_USER" --owner "$BANK_ROLE" "$BANK_DB"
createdb --username "$POSTGRES_USER" --owner "$POSTGRES_USER" "$TEST_DB"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$BANK_DB" <<SQL
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT ALL ON SCHEMA public TO ${BANK_ROLE};
SQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<SQL
REVOKE CONNECT ON DATABASE ${BANK_DB} FROM PUBLIC;
GRANT CONNECT ON DATABASE ${BANK_DB} TO ${BANK_ROLE};
SQL

echo "initialised: ${POSTGRES_DB} (application), ${BANK_DB} (decryption service), ${TEST_DB} (tests)"
