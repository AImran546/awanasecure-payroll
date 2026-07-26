"""WSGI entry point for the Finance Decryption Service (port 8003)."""

from __future__ import annotations

from app.factory import create_app

app = create_app()

if __name__ == "__main__":  # pragma: no cover - developer convenience only
    app.run(host="127.0.0.1", port=8003)
