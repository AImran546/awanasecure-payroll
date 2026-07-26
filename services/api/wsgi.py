"""WSGI entry point for the payroll application API."""

from __future__ import annotations

import os
from pathlib import Path

SERVICE_ROOT = Path(__file__).resolve().parent
REPO_ROOT = SERVICE_ROOT.parents[1]

try:  # pragma: no cover - convenience for local runs
    from dotenv import load_dotenv

    for candidate in (SERVICE_ROOT / ".env", REPO_ROOT / ".env"):
        if candidate.exists():
            load_dotenv(candidate, override=False)
except ImportError:  # pragma: no cover
    pass

from app.factory import create_app  # noqa: E402

app = create_app()


if __name__ == "__main__":
    app.run(
        host=os.environ.get("API_HOST", "127.0.0.1"),
        port=int(os.environ.get("API_PORT", "8001")),
        debug=os.environ.get("FLASK_DEBUG", "0") == "1",
    )
