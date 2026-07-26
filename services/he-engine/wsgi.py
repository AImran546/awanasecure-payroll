"""WSGI entry point for the HE processing engine.

    gunicorn --chdir services/he-engine --bind 0.0.0.0:8002 wsgi:app

One worker process owns one SEAL evaluation context and one Node worker, so
scale this tier with processes rather than with threads inside a process.
"""

from __future__ import annotations

from app.config import load_config
from app.factory import create_app

app = create_app()


if __name__ == "__main__":  # pragma: no cover - local development only
    # Windows has no gunicorn wheel; `python wsgi.py` is the dev equivalent.
    config = load_config()
    app.run(host="127.0.0.1", port=config.port, debug=config.debug, threaded=True)
