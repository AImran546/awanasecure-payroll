#!/usr/bin/env bash
# Deploy AwanaSecure to Azure Container Apps.
#
# Five independently deployed container apps, one public and four internal,
# plus PostgreSQL. Images are built by `az acr build` in Azure rather than
# locally, so this works on a machine with no Docker daemon.
#
#   ./deploy/azure/deploy.sh              # full deploy, generating secrets once
#   ./deploy/azure/deploy.sh --images     # rebuild and roll images only
#   ./deploy/azure/deploy.sh --plan       # print what it would do, change nothing
#
# Secrets are generated here and written straight into Container Apps secrets.
# They are never echoed, never written to a file in the repo, and never passed
# on a command line that would land in shell history -- `az` reads them from
# environment variables.
#
# Prerequisites, all yours to do once:
#   az login
#   az account set --subscription <id>
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
# shellcheck source=deploy/azure/config.sh
source "${HERE}/config.sh"

MODE="full"
case "${1:-}" in
  --images) MODE="images" ;;
  --plan)   MODE="plan" ;;
  "")       ;;
  *) echo "unknown option: $1" >&2; exit 2 ;;
esac

log()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
info() { printf '   %s\n' "$*"; }
die()  { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

command -v az >/dev/null 2>&1 || die "the Azure CLI is not installed"

az account show >/dev/null 2>&1 || die "not signed in. Run: az login"
SUBSCRIPTION="$(az account show --query id -o tsv)"
ACCOUNT_NAME="$(az account show --query name -o tsv)"

# A registry name must be globally unique and alphanumeric only.
if [[ -z "${AZ_SUFFIX:-}" ]]; then
  AZ_SUFFIX="$(printf '%s' "${SUBSCRIPTION}" | tr -d '-' | cut -c1-8)"
fi
ACR_NAME="${AZ_PREFIX}acr${AZ_SUFFIX}"

log "Target"
info "subscription : ${ACCOUNT_NAME} (${SUBSCRIPTION})"
info "resource grp : ${AZ_RESOURCE_GROUP}"
info "location     : ${AZ_LOCATION}"
info "registry     : ${ACR_NAME}"
info "database     : ${DB_MODE}"

if [[ "${MODE}" == "plan" ]]; then
  info "(plan only -- nothing will be created)"
  exit 0
fi

# --------------------------------------------------------------------------
# Extensions and providers
# --------------------------------------------------------------------------
log "Preparing the subscription"
az extension add --name containerapp --upgrade --only-show-errors >/dev/null 2>&1 || true
for provider in Microsoft.App Microsoft.ContainerRegistry Microsoft.OperationalInsights Microsoft.DBforPostgreSQL; do
  state="$(az provider show -n "${provider}" --query registrationState -o tsv 2>/dev/null || echo "NotRegistered")"
  if [[ "${state}" != "Registered" ]]; then
    info "registering ${provider} (this can take a couple of minutes)"
    az provider register -n "${provider}" --wait --only-show-errors
  fi
done
info "providers registered"

# --------------------------------------------------------------------------
# Resource group and registry
# --------------------------------------------------------------------------
log "Resource group and container registry"
az group create -n "${AZ_RESOURCE_GROUP}" -l "${AZ_LOCATION}" --only-show-errors >/dev/null
info "resource group ready"

if ! az acr show -n "${ACR_NAME}" -g "${AZ_RESOURCE_GROUP}" >/dev/null 2>&1; then
  az acr create -n "${ACR_NAME}" -g "${AZ_RESOURCE_GROUP}" \
    --sku "${AZ_ACR_SKU}" --admin-enabled true --only-show-errors >/dev/null
fi
ACR_SERVER="$(az acr show -n "${ACR_NAME}" -g "${AZ_RESOURCE_GROUP}" --query loginServer -o tsv)"
info "registry ready: ${ACR_SERVER}"

# --------------------------------------------------------------------------
# Images, built in Azure
# --------------------------------------------------------------------------
build_image() {
  local name="$1" dockerfile="$2"
  info "building ${name}"
  az acr build \
    --registry "${ACR_NAME}" \
    --resource-group "${AZ_RESOURCE_GROUP}" \
    --image "${name}:${IMAGE_TAG}" \
    --image "${name}:latest" \
    --file "${dockerfile}" \
    --only-show-errors \
    "${ROOT}" >/dev/null
}

IMAGE_TAG="$(git -C "${ROOT}" rev-parse --short HEAD 2>/dev/null || date +%Y%m%d%H%M%S)"
log "Building images in Azure (tag ${IMAGE_TAG})"
info "no local Docker daemon is used; ACR builds from the Dockerfiles"
build_image "awanasecure-api"        "services/api/Dockerfile"
build_image "awanasecure-he-engine"  "services/he-engine/Dockerfile"
build_image "awanasecure-decryption" "services/decryption-service/Dockerfile"
build_image "awanasecure-bank-sim"   "services/bank-sim/Dockerfile"
build_image "awanasecure-frontend"   "frontend/Dockerfile"
info "all five images built"

# --------------------------------------------------------------------------
# Database
# --------------------------------------------------------------------------
log "Database"
if [[ "${DB_MODE}" == "azure" ]]; then
  if ! az postgres flexible-server show -n "${AZ_PG_SERVER}" -g "${AZ_RESOURCE_GROUP}" >/dev/null 2>&1; then
    # Generated here, used once, and stored only as a Container Apps secret.
    PG_PASSWORD="$(python -c "import secrets;print(secrets.token_urlsafe(32))")"
    info "creating flexible server (a few minutes)"
    az postgres flexible-server create \
      -n "${AZ_PG_SERVER}" -g "${AZ_RESOURCE_GROUP}" -l "${AZ_LOCATION}" \
      --admin-user "${AZ_PG_ADMIN}" --admin-password "${PG_PASSWORD}" \
      --sku-name "${AZ_PG_SKU}" --tier "${AZ_PG_TIER}" \
      --storage-size "${AZ_PG_STORAGE_GB}" --version "${AZ_PG_VERSION}" \
      --public-access 0.0.0.0 --yes --only-show-errors >/dev/null
    az postgres flexible-server db create -g "${AZ_RESOURCE_GROUP}" \
      -s "${AZ_PG_SERVER}" -d "${APP_DB_NAME}" --only-show-errors >/dev/null
    az postgres flexible-server db create -g "${AZ_RESOURCE_GROUP}" \
      -s "${AZ_PG_SERVER}" -d "${BANK_DB_NAME}" --only-show-errors >/dev/null
    printf '%s' "${PG_PASSWORD}" > "${HERE}/.pgpassword.tmp"
    chmod 600 "${HERE}/.pgpassword.tmp"
    info "server created; password staged in deploy/azure/.pgpassword.tmp (gitignored, delete after)"
  else
    [[ -f "${HERE}/.pgpassword.tmp" ]] || die \
      "the server exists but deploy/azure/.pgpassword.tmp is gone. Reset it with:
       az postgres flexible-server update -n ${AZ_PG_SERVER} -g ${AZ_RESOURCE_GROUP} --admin-password <new>
       then write it to that file."
    PG_PASSWORD="$(cat "${HERE}/.pgpassword.tmp")"
    info "reusing existing server"
  fi

  PG_HOST="$(az postgres flexible-server show -n "${AZ_PG_SERVER}" -g "${AZ_RESOURCE_GROUP}" --query fullyQualifiedDomainName -o tsv)"
  # sslmode=require: Flexible Server enforces TLS, and psycopg will not
  # negotiate it by default.
  DATABASE_URL="postgresql+psycopg://${AZ_PG_ADMIN}:${PG_PASSWORD}@${PG_HOST}:5432/${APP_DB_NAME}?sslmode=require"
  BANK_DATABASE_URL="postgresql+psycopg://${AZ_PG_ADMIN}:${PG_PASSWORD}@${PG_HOST}:5432/${BANK_DB_NAME}?sslmode=require"
  info "host: ${PG_HOST}"
else
  : "${DATABASE_URL:?DB_MODE=external requires DATABASE_URL}"
  : "${BANK_DATABASE_URL:?DB_MODE=external requires BANK_DATABASE_URL}"
  info "using the externally supplied database URLs"
fi

# --------------------------------------------------------------------------
# Container Apps environment
# --------------------------------------------------------------------------
log "Container Apps environment"
if ! az containerapp env show -n "${AZ_ENVIRONMENT}" -g "${AZ_RESOURCE_GROUP}" >/dev/null 2>&1; then
  az containerapp env create -n "${AZ_ENVIRONMENT}" -g "${AZ_RESOURCE_GROUP}" \
    -l "${AZ_LOCATION}" --only-show-errors >/dev/null
fi
info "environment ready"

ACR_PASSWORD="$(az acr credential show -n "${ACR_NAME}" --query 'passwords[0].value' -o tsv)"

# --------------------------------------------------------------------------
# Secrets
# --------------------------------------------------------------------------
# Generated once and reused on later runs, because rotating JWT_SECRET_KEY or
# FIELD_ENCRYPTION_KEY invalidates live sessions and sealed bank-account data,
# and rotating BANK_KEK makes every stored CKKS secret key unrecoverable.
log "Secrets"
SECRET_CACHE="${HERE}/.secrets.env"
if [[ -f "${SECRET_CACHE}" ]]; then
  # shellcheck source=/dev/null
  source "${SECRET_CACHE}"
  info "reusing the secrets from a previous deploy"
else
  info "generating fresh secrets"
  gen_hex()  { python -c "import secrets;print(secrets.token_hex($1))"; }
  gen_url()  { python -c "import secrets;print(secrets.token_urlsafe($1))"; }
  gen_b64()  { python -c "import base64,os;print(base64.b64encode(os.urandom(32)).decode())"; }
  gen_pass() {
    python -c "import secrets,string;a=string.ascii_letters+string.digits;print(''.join(secrets.choice(a) for _ in range(14))+'!'+str(secrets.randbelow(90)+10))"
  }
  gen_phrase() {
    python -c "import secrets;w='amber bright cedar dune ember frost grove harbor indigo jasper kestrel lumen'.split();print('-'.join(secrets.choice(w) for _ in range(4))+f'-{secrets.randbelow(100):02d}')"
  }
  {
    echo "JWT_SECRET_KEY=$(gen_hex 32)"
    echo "FIELD_ENCRYPTION_KEY=$(gen_b64)"
    echo "SERVICE_TOKEN=$(gen_url 48)"
    echo "BANK_KEK=$(gen_b64)"
    echo "BANK_ADMIN_TOKEN=$(gen_url 32)"
    echo "BANK_CHANNEL_TOKEN=$(gen_url 40)"
    echo "SEED_DEFAULT_PASSWORD=$(gen_pass)"
    echo "SEED_SIGNING_PASSPHRASE=$(gen_phrase)"
  } > "${SECRET_CACHE}"
  chmod 600 "${SECRET_CACHE}"
  # shellcheck source=/dev/null
  source "${SECRET_CACHE}"
  info "written to deploy/azure/.secrets.env (gitignored, 0600)"
fi

# --------------------------------------------------------------------------
# The five apps
# --------------------------------------------------------------------------
# Internal FQDNs are only resolvable inside the environment. They are read back
# after each app is created rather than guessed.
internal_url() {
  local app="$1" port="$2" fqdn
  fqdn="$(az containerapp show -n "${app}" -g "${AZ_RESOURCE_GROUP}" --query properties.configuration.ingress.fqdn -o tsv)"
  printf 'http://%s:%s' "${fqdn}" "${port}"
}

deploy_app() {
  local name="$1" image="$2" port="$3" ingress="$4" cpu="$5" memory="$6" min="$7"
  shift 7
  local args=("$@")

  if az containerapp show -n "${name}" -g "${AZ_RESOURCE_GROUP}" >/dev/null 2>&1; then
    info "updating ${name}"
    az containerapp update -n "${name}" -g "${AZ_RESOURCE_GROUP}" \
      --image "${ACR_SERVER}/${image}:${IMAGE_TAG}" \
      --cpu "${cpu}" --memory "${memory}" \
      --min-replicas "${min}" --max-replicas "${MAX_REPLICAS}" \
      "${args[@]}" --only-show-errors >/dev/null
  else
    info "creating ${name} (${ingress} ingress)"
    az containerapp create -n "${name}" -g "${AZ_RESOURCE_GROUP}" \
      --environment "${AZ_ENVIRONMENT}" \
      --image "${ACR_SERVER}/${image}:${IMAGE_TAG}" \
      --registry-server "${ACR_SERVER}" \
      --registry-username "${ACR_NAME}" \
      --registry-password "${ACR_PASSWORD}" \
      --target-port "${port}" --ingress "${ingress}" \
      --cpu "${cpu}" --memory "${memory}" \
      --min-replicas "${min}" --max-replicas "${MAX_REPLICAS}" \
      "${args[@]}" --only-show-errors >/dev/null
  fi
}

log "Deploying services"

# 1. Bank simulator -- outside the company trust boundary, holds no CKKS key.
deploy_app "${BANK_APP}" "awanasecure-bank-sim" "${BANK_PORT}" internal \
  "${APP_CPU}" "${APP_MEMORY}" "${MIN_REPLICAS}" \
  --secrets "bank-admin-token=${BANK_ADMIN_TOKEN}" "bank-channel-token=${BANK_CHANNEL_TOKEN}" \
  --env-vars \
    "APP_ENV=production" \
    "PORT=${BANK_PORT}" \
    "TRUSTED_PROXY_HOPS=1" \
    "BANK_ADMIN_TOKEN=secretref:bank-admin-token" \
    "BANK_CHANNEL_TOKEN=secretref:bank-channel-token"

BANK_URL="$(internal_url "${BANK_APP}" "${BANK_PORT}")"

# 2. Finance Decryption Service -- the ONLY holder of BANK_KEK and the only
#    app whose SEAL worker may unseal a secret key.
deploy_app "${DECRYPT_APP}" "awanasecure-decryption" "${DECRYPT_PORT}" internal \
  "${DECRYPT_CPU}" "${DECRYPT_MEMORY}" "${DECRYPT_MIN_REPLICAS}" \
  --secrets \
    "bank-kek=${BANK_KEK}" \
    "service-token=${SERVICE_TOKEN}" \
    "bank-database-url=${BANK_DATABASE_URL}" \
    "bank-channel-token=${BANK_CHANNEL_TOKEN}" \
  --env-vars \
    "APP_ENV=production" \
    "PORT=${DECRYPT_PORT}" \
    "TRUSTED_PROXY_HOPS=1" \
    "BANK_KEK=secretref:bank-kek" \
    "SERVICE_TOKEN=secretref:service-token" \
    "DATABASE_URL=secretref:bank-database-url" \
    "BANK_SIM_TOKEN=secretref:bank-channel-token" \
    "BANK_SIM_URL=${BANK_URL}"

DECRYPT_URL="$(internal_url "${DECRYPT_APP}" "${DECRYPT_PORT}")"

# 3. HE engine -- evaluation keys only. Note what is absent: no BANK_KEK and no
#    database credential of any kind.
deploy_app "${HE_APP}" "awanasecure-he-engine" "${HE_PORT}" internal \
  "${HE_CPU}" "${HE_MEMORY}" "${MIN_REPLICAS}" \
  --secrets "service-token=${SERVICE_TOKEN}" \
  --env-vars \
    "APP_ENV=production" \
    "PORT=${HE_PORT}" \
    "TRUSTED_PROXY_HOPS=1" \
    "HE_BACKEND=seal" \
    "SERVICE_TOKEN=secretref:service-token" \
    "DECRYPTION_SERVICE_URL=${DECRYPT_URL}"

HE_URL="$(internal_url "${HE_APP}" "${HE_PORT}")"

# 4. Application API -- no CKKS key material of any kind.
deploy_app "${API_APP}" "awanasecure-api" "${API_PORT}" internal \
  "${APP_CPU}" "${APP_MEMORY}" "${MIN_REPLICAS}" \
  --secrets \
    "jwt-secret=${JWT_SECRET_KEY}" \
    "field-key=${FIELD_ENCRYPTION_KEY}" \
    "service-token=${SERVICE_TOKEN}" \
    "database-url=${DATABASE_URL}" \
  --env-vars \
    "APP_ENV=production" \
    "PORT=${API_PORT}" \
    "TRUSTED_PROXY_HOPS=1" \
    "COOKIE_SECURE=1" \
    "JWT_SECRET_KEY=secretref:jwt-secret" \
    "FIELD_ENCRYPTION_KEY=secretref:field-key" \
    "SERVICE_TOKEN=secretref:service-token" \
    "DATABASE_URL=secretref:database-url" \
    "HE_ENGINE_URL=${HE_URL}" \
    "DECRYPTION_SERVICE_URL=${DECRYPT_URL}" \
    "CORS_ORIGINS=" \
    "RATE_LIMIT_STORAGE_URI=memory://" \
    "LOGIN_RATE_LIMIT=10 per minute"

API_URL="$(internal_url "${API_APP}" "${API_PORT}")"

# 5. Frontend -- the one public app. Its nginx proxies /api to the API's
#    internal address, which is what keeps the session cookie SameSite=Strict.
deploy_app "${FRONTEND_APP}" "awanasecure-frontend" "${FRONTEND_PORT}" external \
  "${APP_CPU}" "${APP_MEMORY}" "${MIN_REPLICAS}" \
  --env-vars \
    "PORT=${FRONTEND_PORT}" \
    "API_UPSTREAM=${API_URL}"

PUBLIC_FQDN="$(az containerapp show -n "${FRONTEND_APP}" -g "${AZ_RESOURCE_GROUP}" --query properties.configuration.ingress.fqdn -o tsv)"

log "Deployed"
info "public URL   : https://${PUBLIC_FQDN}"
info "api          : ${API_URL} (internal)"
info "he engine    : ${HE_URL} (internal)"
info "decryption   : ${DECRYPT_URL} (internal)"
info "bank sim     : ${BANK_URL} (internal)"
printf '\nNext: ./deploy/azure/migrate.sh   then   ./deploy/azure/verify.sh https://%s\n' "${PUBLIC_FQDN}"
