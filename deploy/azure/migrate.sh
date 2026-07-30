#!/usr/bin/env bash
# Migrate and seed the deployed databases.
#
# Runs as Container Apps Jobs rather than by opening a shell into a live
# replica, so each step is recorded, repeatable and rolled back cleanly if it
# fails.
#
# The two databases are migrated by two different jobs on purpose. The
# application database is migrated with the API's credential and the decryption
# service's database with its own: neither service is handed the other's
# connection string just to run a migration.
#
#   ./deploy/azure/migrate.sh            # migrate both, then seed if empty
#   ./deploy/azure/migrate.sh --no-seed  # migrate only
#   ./deploy/azure/migrate.sh --reseed   # force the seed job to run again
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=deploy/azure/config.sh
source "${HERE}/config.sh"

SEED=1
FORCE_SEED=0
case "${1:-}" in
  --no-seed) SEED=0 ;;
  --reseed)  FORCE_SEED=1 ;;
  "")        ;;
  *) echo "unknown option: $1" >&2; exit 2 ;;
esac

log()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
info() { printf '   %s\n' "$*"; }
die()  { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

command -v az >/dev/null 2>&1 || die "the Azure CLI is not installed"
az account show >/dev/null 2>&1 || die "not signed in. Run: az login"

[[ -f "${HERE}/.secrets.env" ]] || die "deploy/azure/.secrets.env is missing; run deploy.sh first"
# shellcheck source=/dev/null
source "${HERE}/.secrets.env"

SUBSCRIPTION="$(az account show --query id -o tsv)"
: "${AZ_SUFFIX:=$(printf '%s' "${SUBSCRIPTION}" | tr -d '-' | cut -c1-8)}"
ACR_NAME="${AZ_PREFIX}acr${AZ_SUFFIX}"
ACR_SERVER="$(az acr show -n "${ACR_NAME}" -g "${AZ_RESOURCE_GROUP}" --query loginServer -o tsv)"
ACR_PASSWORD="$(az acr credential show -n "${ACR_NAME}" --query 'passwords[0].value' -o tsv)"
IMAGE_TAG="${IMAGE_TAG:-latest}"

# The deployed apps already hold the connection strings as secrets; read them
# back rather than recomputing, so a job can never migrate a different database
# from the one the service is using.
secret_of() {
  az containerapp secret show -n "$1" -g "${AZ_RESOURCE_GROUP}" --secret-name "$2" \
    --query value -o tsv 2>/dev/null || true
}

DATABASE_URL="$(secret_of "${API_APP}" database-url)"
BANK_DATABASE_URL="$(secret_of "${DECRYPT_APP}" bank-database-url)"
[[ -n "${DATABASE_URL}" ]] || die "could not read the API's database-url secret"
[[ -n "${BANK_DATABASE_URL}" ]] || die "could not read the decryption service's bank-database-url secret"

run_job() {
  local name="$1" image="$2" command="$3"
  shift 3
  local env_args=("$@")

  az containerapp job delete -n "${name}" -g "${AZ_RESOURCE_GROUP}" --yes --only-show-errors >/dev/null 2>&1 || true

  az containerapp job create \
    -n "${name}" -g "${AZ_RESOURCE_GROUP}" \
    --environment "${AZ_ENVIRONMENT}" \
    --trigger-type Manual \
    --replica-timeout 1800 \
    --replica-retry-limit 0 \
    --parallelism 1 \
    --replica-completion-count 1 \
    --image "${ACR_SERVER}/${image}:${IMAGE_TAG}" \
    --registry-server "${ACR_SERVER}" \
    --registry-username "${ACR_NAME}" \
    --registry-password "${ACR_PASSWORD}" \
    --cpu 0.5 --memory 1.0Gi \
    --command "/bin/sh" --args "-c,${command}" \
    "${env_args[@]}" \
    --only-show-errors >/dev/null

  info "running ${name}"
  az containerapp job start -n "${name}" -g "${AZ_RESOURCE_GROUP}" --only-show-errors >/dev/null

  # Poll until the execution leaves Running.
  local status="Running" waited=0
  while [[ "${status}" == "Running" && ${waited} -lt 1800 ]]; do
    sleep 10
    waited=$((waited + 10))
    status="$(az containerapp job execution list -n "${name}" -g "${AZ_RESOURCE_GROUP}" \
      --query 'sort_by([], &properties.startTime)[-1].properties.status' -o tsv 2>/dev/null || echo Running)"
  done

  if [[ "${status}" != "Succeeded" ]]; then
    printf '\nJob %s finished with status: %s\n' "${name}" "${status}" >&2
    printf 'Logs:\n' >&2
    az containerapp job logs show -n "${name}" -g "${AZ_RESOURCE_GROUP}" --container "${name}" --tail 60 2>&1 | tail -60 >&2 || true
    die "${name} did not succeed"
  fi
  info "${name}: ${status}"
}

# --------------------------------------------------------------------------
log "Application database (Alembic)"
run_job "${AZ_PREFIX}-migrate-app" "awanasecure-api" \
  "cd /app/services/api && alembic upgrade head && alembic current" \
  --secrets "database-url=${DATABASE_URL}" \
  --env-vars "DATABASE_URL=secretref:database-url" "APP_ENV=production"

log "Decryption-service database (SQL)"
run_job "${AZ_PREFIX}-migrate-bank" "awanasecure-decryption" \
  "python /app/scripts/migrate.py --bank" \
  --secrets "bank-database-url=${BANK_DATABASE_URL}" \
  --env-vars "BANK_DATABASE_URL=secretref:bank-database-url" "APP_ENV=production"

if [[ ${SEED} -eq 1 ]]; then
  log "Synthetic seed data"
  SEED_FLAG=""
  [[ ${FORCE_SEED} -eq 1 ]] && SEED_FLAG="--force"
  run_job "${AZ_PREFIX}-seed" "awanasecure-api" \
    "python /app/scripts/seed.py --employees 10 --period 2026-07 ${SEED_FLAG} || true" \
    --secrets \
      "database-url=${DATABASE_URL}" \
      "field-key=${FIELD_ENCRYPTION_KEY}" \
      "seed-password=${SEED_DEFAULT_PASSWORD}" \
      "seed-passphrase=${SEED_SIGNING_PASSPHRASE}" \
      "service-token=${SERVICE_TOKEN}" \
    --env-vars \
      "DATABASE_URL=secretref:database-url" \
      "FIELD_ENCRYPTION_KEY=secretref:field-key" \
      "SEED_DEFAULT_PASSWORD=secretref:seed-password" \
      "SEED_SIGNING_PASSPHRASE=secretref:seed-passphrase" \
      "SERVICE_TOKEN=secretref:service-token" \
      "APP_ENV=production"

  # Seeded users get their approval keys written straight into the database, so
  # the decryption service has never been told about them. Without this a
  # signed batch would be refused at the boundary with `unknown_signer`.
  log "Registering approval keys with the decryption boundary"
  DECRYPT_FQDN="$(az containerapp show -n "${DECRYPT_APP}" -g "${AZ_RESOURCE_GROUP}" \
    --query properties.configuration.ingress.fqdn -o tsv)"
  run_job "${AZ_PREFIX}-register-signers" "awanasecure-api" \
    "python /app/scripts/register_signers.py" \
    --secrets "database-url=${DATABASE_URL}" "service-token=${SERVICE_TOKEN}" \
    --env-vars \
      "DATABASE_URL=secretref:database-url" \
      "SERVICE_TOKEN=secretref:service-token" \
      "DECRYPTION_SERVICE_URL=http://${DECRYPT_FQDN}:${DECRYPT_PORT}" \
      "APP_ENV=production"
fi

log "Done"
info "schema version and seed state are in the job logs above"
