# Payroll application API.
#
# This tier holds no CKKS key of any kind, so it needs no Node runtime and no
# SEAL worker -- the absence of both is part of the trust boundary rather than
# an oversight.
FROM python:3.11-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN adduser --system --group --home /app awana

WORKDIR /app

COPY services/common /app/services/common
COPY services/api/requirements.txt /app/services/api/requirements.txt

RUN python -m pip install --upgrade pip \
 && python -m pip install -r /app/services/api/requirements.txt

COPY services/api /app/services/api
COPY scripts /app/scripts

ENV PYTHONPATH=/app/services/api:/app/services/common
WORKDIR /app/services/api

USER awana
EXPOSE 8001

HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
  CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8001/health')"

CMD ["gunicorn", "--bind", "0.0.0.0:8001", "--workers", "2", "--threads", "4", \
     "--timeout", "300", "--access-logfile", "-", "wsgi:app"]
