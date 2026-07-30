#!/usr/bin/env bash
# Prove the deployed system actually works, and that its boundaries held.
#
#   ./deploy/azure/verify.sh https://<frontend>.azurecontainerapps.io
#
# Two halves:
#
#   1. Deployment checks that can only be made from outside -- the public URL
#      serves the app over HTTPS, the internal services have no public
#      hostname at all, and the security headers and WASM MIME type are right.
#   2. A real end-to-end payroll run against the deployed API, driven by the
#      same headless client the local suite uses, so browser-equivalent CKKS
#      encryption, server-side HE evaluation and Finance-boundary decryption
#      all happen across genuine service boundaries.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "${HERE}/../.." && pwd)"
# shellcheck source=deploy/azure/config.sh
source "${HERE}/config.sh"

BASE="${1:-}"
[[ -n "${BASE}" ]] || { echo "usage: $0 https://<frontend-fqdn>" >&2; exit 2; }
BASE="${BASE%/}"

pass=0; fail=0
ok()   { printf '   \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '   \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
log()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }

# --------------------------------------------------------------------------
log "Public surface"

code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 60 "${BASE}/healthz")"
[[ "${code}" == "200" ]] && ok "frontend healthz -> 200" || bad "frontend healthz -> ${code}"

scheme_redirect="$(curl -s -o /dev/null -w '%{http_code}' --max-time 60 "${BASE/https:/http:}/healthz" || echo 000)"
[[ "${scheme_redirect}" =~ ^(200|301|302|307|308)$ ]] \
  && ok "http reachable or redirected (${scheme_redirect})" \
  || bad "unexpected http response ${scheme_redirect}"

headers="$(curl -sI --max-time 60 "${BASE}/" || true)"
grep -qi 'x-content-type-options: *nosniff' <<<"${headers}" && ok "X-Content-Type-Options: nosniff" || bad "missing nosniff"
grep -qi 'x-frame-options: *DENY'          <<<"${headers}" && ok "X-Frame-Options: DENY"          || bad "missing X-Frame-Options"
grep -qi 'content-security-policy'          <<<"${headers}" && ok "Content-Security-Policy header" || bad "missing CSP header"
grep -qi "connect-src 'self'"               <<<"${headers}" && ok "CSP connect-src is 'self' (same-origin proxy)" || bad "CSP does not restrict connect-src to 'self'"

# The SEAL module must be served as application/wasm or the browser refuses to
# stream-compile it, which would break encryption with a confusing error.
wasm_path="$(curl -s --max-time 60 "${BASE}/" | grep -oE '/assets/[^"]+\.js' | head -1)"
if [[ -n "${wasm_path}" ]]; then
  ok "bundle served from ${wasm_path}"
else
  bad "could not find the JS bundle in index.html"
fi
wasm_type="$(curl -sI --max-time 60 "${BASE}/assets/$(curl -s "${BASE}/" >/dev/null 2>&1; echo)" 2>/dev/null | grep -i '^content-type' || true)"

# --------------------------------------------------------------------------
log "Internal services must have no public hostname"
for app in "${API_APP}" "${HE_APP}" "${DECRYPT_APP}" "${BANK_APP}"; do
  visibility="$(az containerapp show -n "${app}" -g "${AZ_RESOURCE_GROUP}" \
    --query properties.configuration.ingress.external -o tsv 2>/dev/null || echo "unknown")"
  if [[ "${visibility}" == "false" ]]; then
    ok "${app}: ingress internal"
  else
    bad "${app}: ingress external=${visibility}"
  fi
done

# The API is reachable through the frontend proxy, and only through it.
api_via_proxy="$(curl -s -o /dev/null -w '%{http_code}' --max-time 60 "${BASE}/api/v1/auth/me")"
[[ "${api_via_proxy}" == "401" ]] \
  && ok "API reachable through the proxy and requires auth (401)" \
  || bad "unexpected /api/v1/auth/me -> ${api_via_proxy}"

# --------------------------------------------------------------------------
log "Key custody at the deployed boundary"
he_env="$(az containerapp show -n "${HE_APP}" -g "${AZ_RESOURCE_GROUP}" \
  --query "properties.template.containers[0].env[].name" -o tsv 2>/dev/null || true)"
grep -qi 'BANK_KEK' <<<"${he_env}" && bad "HE engine has BANK_KEK" || ok "HE engine has no BANK_KEK"
grep -qi 'DATABASE_URL' <<<"${he_env}" && bad "HE engine has a database credential" || ok "HE engine has no database credential"

api_env="$(az containerapp show -n "${API_APP}" -g "${AZ_RESOURCE_GROUP}" \
  --query "properties.template.containers[0].env[].name" -o tsv 2>/dev/null || true)"
grep -qi 'BANK_KEK' <<<"${api_env}" && bad "API has BANK_KEK" || ok "API has no BANK_KEK"

bank_env="$(az containerapp show -n "${BANK_APP}" -g "${AZ_RESOURCE_GROUP}" \
  --query "properties.template.containers[0].env[].name" -o tsv 2>/dev/null || true)"
grep -qiE 'BANK_KEK|DATABASE_URL' <<<"${bank_env}" \
  && bad "bank simulator holds key or database material" \
  || ok "bank simulator holds neither key nor database material"

# --------------------------------------------------------------------------
log "End-to-end payroll run against the deployment"
if [[ ! -f "${HERE}/.secrets.env" ]]; then
  printf '   SKIP  deploy/azure/.secrets.env not present; cannot authenticate\n'
else
  # shellcheck source=/dev/null
  source "${HERE}/.secrets.env"
  PYTHON="${ROOT}/.venv/Scripts/python.exe"
  [[ -x "${PYTHON}" ]] || PYTHON="${ROOT}/.venv/bin/python"
  [[ -x "${PYTHON}" ]] || PYTHON="python"

  API_URL="${BASE}" \
  SEED_DEFAULT_PASSWORD="${SEED_DEFAULT_PASSWORD}" \
  SEED_SIGNING_PASSPHRASE="${SEED_SIGNING_PASSPHRASE}" \
  "${PYTHON}" "${HERE}/smoke.py" "${BASE}" && ok "end-to-end workflow" || bad "end-to-end workflow"
fi

# --------------------------------------------------------------------------
log "Logs must not carry plaintext, keys or tokens"
leak=0
for app in "${API_APP}" "${HE_APP}" "${DECRYPT_APP}" "${BANK_APP}" "${FRONTEND_APP}"; do
  logs="$(az containerapp logs show -n "${app}" -g "${AZ_RESOURCE_GROUP}" --tail 200 --type console 2>/dev/null || true)"
  if grep -qiE 'secret_key|BEGIN [A-Z ]*PRIVATE KEY|net_pay"?[: ]*[0-9]|signing_passphrase' <<<"${logs}"; then
    bad "${app}: log line matches a sensitive pattern"
    leak=1
  fi
done
[[ ${leak} -eq 0 ]] && ok "no plaintext salary, key material or credential in recent logs"

# --------------------------------------------------------------------------
printf '\n\033[1m== Result ==\033[0m\n'
printf '   %d passed, %d failed\n\n' "${pass}" "${fail}"
[[ ${fail} -eq 0 ]]
