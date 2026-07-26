# External bank simulator.
#
# Deliberately the smallest image in the stack: no Node runtime, no SEAL worker,
# no database driver. It cannot decrypt anything because it has nothing to
# decrypt with.
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN adduser --system --group --home /app bank

WORKDIR /app
COPY services/bank-sim/requirements.txt /app/requirements.txt
RUN python -m pip install --upgrade pip && python -m pip install -r /app/requirements.txt

COPY services/bank-sim /app

ENV PYTHONPATH=/app
USER bank
EXPOSE 8004

HEALTHCHECK --interval=15s --timeout=5s --retries=5 \
  CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8004/health')"

CMD ["gunicorn", "--bind", "0.0.0.0:8004", "--workers", "2", "--access-logfile", "-", "wsgi:app"]
