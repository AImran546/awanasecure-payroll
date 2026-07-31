# Finance Decryption Service -- the only holder of the CKKS secret key.
#
# This is the one image that receives BANK_KEK, and the only one whose SEAL
# worker is started with --allow-secret-key and --allow-keygen. It has its own
# database credential, separate from the application API's.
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
    NODE_MAJOR=22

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

RUN adduser --system --group --home /app decryption

WORKDIR /app
COPY services/common /app/services/common
COPY services/decryption-service/requirements.txt /app/services/decryption-service/requirements.txt
RUN python -m pip install --upgrade pip \
 && cd /app/services/decryption-service \
 && python -m pip install -r requirements.txt

COPY --from=seal /seal /app/services/sealbridge
COPY services/decryption-service /app/services/decryption-service
COPY scripts /app/scripts

ENV PYTHONPATH=/app/services/decryption-service:/app/services/common \
    SEALBRIDGE_WORKER=/app/services/sealbridge/src/worker.mjs

WORKDIR /app/services/decryption-service
USER decryption
ENV PORT=8003
EXPOSE 8003


# A single worker keeps the unsealed key in exactly one process.

HEALTHCHECK --interval=15s --timeout=5s --start-period=45s --retries=6   CMD python -c "import os,urllib.request;urllib.request.urlopen('http://127.0.0.1:'+os.environ.get('PORT','8003')+'/health')"

# sh -c so ${PORT} expands; exec so gunicorn replaces the shell and becomes
# PID 1, which is what makes SIGTERM reach it during a rolling deploy.
CMD ["sh", "-c", "exec gunicorn --bind 0.0.0.0:${PORT:-8003} --workers 1 --threads ${GUNICORN_THREADS:-4} --timeout ${GUNICORN_TIMEOUT:-900} --access-logfile - wsgi:app"]
