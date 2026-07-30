# Deployment identifiers and sizing for the Azure Container Apps deployment.
#
# Nothing secret lives here. Every credential is generated at deploy time and
# stored as a Container Apps secret; see deploy/azure/README.md.
#
# Override any of these in the environment before sourcing:
#   AZ_LOCATION=westeurope ./deploy/azure/deploy.sh

# --- naming ---------------------------------------------------------------
# Azure requires globally unique names for the registry, so a suffix is derived
# from the subscription id at deploy time if AZ_SUFFIX is not set.
: "${AZ_PREFIX:=awanasecure}"
: "${AZ_RESOURCE_GROUP:=${AZ_PREFIX}-rg}"
: "${AZ_ENVIRONMENT:=${AZ_PREFIX}-env}"

# Free Container Apps quota and the student credit both behave best in a
# mainstream region. eastus has the widest feature availability.
: "${AZ_LOCATION:=eastus}"

# --- container registry ---------------------------------------------------
# Basic is the cheapest tier and is ample: five small images, one consumer.
: "${AZ_ACR_SKU:=Basic}"

# --- database -------------------------------------------------------------
# Burstable B1ms is the smallest Flexible Server and the single largest line on
# the bill. DB_MODE=external skips it entirely and uses an existing
# DATABASE_URL/BANK_DATABASE_URL instead (a free Neon or Supabase instance),
# which is the cheaper path if the credit needs to stretch.
: "${DB_MODE:=azure}"                 # azure | external
: "${AZ_PG_SKU:=Standard_B1ms}"
: "${AZ_PG_TIER:=Burstable}"
: "${AZ_PG_STORAGE_GB:=32}"
: "${AZ_PG_VERSION:=16}"
: "${AZ_PG_ADMIN:=awanaadmin}"
: "${AZ_PG_SERVER:=${AZ_PREFIX}-pg}"
: "${APP_DB_NAME:=awana_payroll}"
: "${BANK_DB_NAME:=awana_bank}"

# --- container apps -------------------------------------------------------
# The consumption plan bills per vCPU-second and scales to zero, so idle cost is
# nil. Minimums are 0 for everything except the decryption service: unsealing
# the CKKS secret key and loading Galois keys takes long enough that a cold
# start inside a payroll run would look like a failure.
: "${APP_CPU:=0.5}"
: "${APP_MEMORY:=1.0Gi}"

# The SEAL worker holds evaluation keys in memory; 1 GiB is not enough headroom
# for a 100-employee batch alongside the Python process.
: "${HE_CPU:=1.0}"
: "${HE_MEMORY:=2.0Gi}"
: "${DECRYPT_CPU:=1.0}"
: "${DECRYPT_MEMORY:=2.0Gi}"

: "${MIN_REPLICAS:=0}"
: "${DECRYPT_MIN_REPLICAS:=1}"
: "${MAX_REPLICAS:=2}"

# --- service names --------------------------------------------------------
# Only the frontend gets external ingress. The other four are internal: they
# resolve inside the Container Apps environment and have no public hostname.
FRONTEND_APP="${AZ_PREFIX}-frontend"
API_APP="${AZ_PREFIX}-api"
HE_APP="${AZ_PREFIX}-he-engine"
DECRYPT_APP="${AZ_PREFIX}-decryption"
BANK_APP="${AZ_PREFIX}-bank-sim"

# Container Apps listens on one port per app; internal callers use the app's
# internal FQDN on that port.
FRONTEND_PORT=8080
API_PORT=8001
HE_PORT=8002
DECRYPT_PORT=8003
BANK_PORT=8004
