#!/usr/bin/env bash
# One-time Codespace setup.
#
# Generates the secrets the Compose stack requires and installs the Python
# tooling used to drive the deployed stack from outside (tests, smoke checks,
# benchmarks). It deliberately does *not* start anything: bringing the stack up
# is an explicit step, because building five images takes a few minutes and
# burns free core-hours.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

printf '\n== Python tooling ==\n'
python -m pip install --quiet --upgrade pip
# services/api/requirements.txt starts with `-e ../common`, which pip resolves
# relative to the *working directory*, not to the requirements file. Installing
# from inside services/api is what makes that path mean what it says.
python -m pip install --quiet -e services/common
(cd services/api && python -m pip install --quiet -r requirements.txt)
python -m pip install --quiet pytest requests python-dotenv

printf '\n== SEAL worker dependencies ==\n'
(cd services/sealbridge && npm install --silent --no-audit --no-fund)

printf '\n== Secrets ==\n'
if [[ -f .env ]]; then
  echo "   .env already exists, leaving it alone"
else
  python scripts/generate_secrets.py --write
  # Inside a Codespace the portal is reached over HTTPS through GitHub's port
  # forwarder, so the session cookie must be marked Secure or the browser will
  # drop it. The proxy is a single hop in front of the API.
  {
    echo ""
    echo "# --- Codespaces ---"
    echo "COOKIE_SECURE=1"
    echo "TRUSTED_PROXY_HOPS=1"
    echo "CORS_ORIGINS="
    echo "POSTGRES_PASSWORD=$(python -c 'import secrets;print(secrets.token_urlsafe(24))')"
  } >> .env
  echo "   wrote .env (gitignored)"
fi

cat <<'NEXT'

== Ready ==

Bring the stack up (first build takes 5-10 minutes):

    docker compose up -d --build
    docker compose ps

Migrate and seed:

    docker compose exec api alembic upgrade head
    docker compose exec decryption-service python /app/scripts/migrate.py --bank
    docker compose exec api python /app/scripts/seed.py --employees 10 --period 2026-07
    docker compose exec api python /app/scripts/register_signers.py

Then open the PORTS tab, set port 5173 to Public, and use the forwarded URL.
Only that port is published; the API, HE engine, decryption service and bank
simulator stay on the private compose network.

Verify it works end to end:

    set -a; . ./.env; set +a
    python deploy/azure/smoke.py https://<your-forwarded-host>

NEXT
