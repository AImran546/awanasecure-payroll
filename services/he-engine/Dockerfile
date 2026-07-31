# Homomorphic processing engine.
#
# Holds the CKKS context, public key, relinearisation keys and Galois keys.
# It is given no database credential and no BANK_KEK, and the SEAL worker it
# spawns is started without --allow-secret-key, so this container has no path to
# a secret key even if it is fully compromised.
FROM node:20-bookworm-slim AS seal

WORKDIR /seal
COPY services/sealbridge/package.json services/sealbridge/package-lock.json* ./
RUN npm ci --omit=dev || npm install --omit=dev
COPY services/sealbridge/src ./src


FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    NODE_MAJOR=20

# The SEAL worker is a Node process, so this image needs a Node runtime.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl gnupg \
 && mkdir -p /etc/apt/keyrings \
 && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key \
      | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg \
 && echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_${NODE_MAJOR}.x nodistro main" \
      > /etc/apt/sources.list.d/nodesource.list \
 && apt-get update && apt-get install -y --no-install-recommends nodejs \
 && apt-get purge -y curl gnupg && apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/*

RUN adduser --system --group --home /app engine

WORKDIR /app
COPY services/common /app/services/common
COPY services/he-engine/requirements.txt /app/services/he-engine/requirements.txt
RUN python -m pip install --upgrade pip \
 && cd /app/services/he-engine \
 && python -m pip install -r requirements.txt

COPY --from=seal /seal /app/services/sealbridge
COPY services/he-engine /app/services/he-engine

ENV PYTHONPATH=/app/services/he-engine:/app/services/common \
    SEALBRIDGE_WORKER=/app/services/sealbridge/src/worker.mjs

WORKDIR /app/services/he-engine
USER engine
ENV PORT=8002
EXPOSE 8002


# One worker, several threads: the SEAL bridge is a single long-lived process
# per worker, and duplicating it would duplicate the loaded evaluation keys.

HEALTHCHECK --interval=15s --timeout=5s --start-period=45s --retries=6   CMD python -c "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8002')+'/health')"

# sh -c so ${PORT} expands; exec so gunicorn replaces the shell and becomes
# PID 1, which is what makes SIGTERM reach it during a rolling deploy.
CMD ["sh", "-c", "exec gunicorn --bind 0.0.0.0:${PORT:-8002} --workers 1 --threads ${GUNICORN_THREADS:-8} --timeout ${GUNICORN_TIMEOUT:-600} --access-logfile - wsgi:app"]
