"""Application factory for the HE processing engine.

Logging here is structured and deliberately narrow. A ciphertext body is never
written to a log line: this service handles nothing but ciphertext, so any
formatter that echoed a request body would defeat the point of the tier. Long
values are collapsed to a length and a digest before they reach a handler.
"""

from __future__ import annotations

import atexit
import hashlib
import json
import logging
import secrets
import sys
import time
from typing import Any

from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException

from awana_common.errors import AwanaError
from awana_common.proxy import apply_proxy_fix

from app.backends import create_backend
from app.config import Config, load_config
from app.engine import HeEngine
from app.routes import bp as he_bp

#: Anything longer than this in a log field is summarised rather than printed.
_MAX_LOGGED_VALUE = 96

_RESERVED_LOG_FIELDS = frozenset(
    logging.LogRecord("", 0, "", 0, "", None, None).__dict__
) | {"asctime", "message", "taskName"}


def summarise(value: Any) -> Any:
    """Collapses anything that could be a ciphertext into length plus digest."""
    if isinstance(value, (bytes, bytearray)):
        return f"[{len(value)} bytes sha256:{hashlib.sha256(value).hexdigest()[:16]}]"
    if isinstance(value, str) and len(value) > _MAX_LOGGED_VALUE:
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
        return f"[{len(value)} chars sha256:{digest}]"
    if isinstance(value, dict):
        return {key: summarise(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [summarise(item) for item in value]
    return value


class JsonFormatter(logging.Formatter):
    """One JSON object per line, with the request id and any caller extras."""

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "service": "he-engine",
            "message": record.getMessage(),
            "request_id": getattr(record, "request_id", None) or "-",
        }
        for key, value in record.__dict__.items():
            if key not in _RESERVED_LOG_FIELDS and key != "request_id":
                entry[key] = summarise(value)
        if record.exc_info:
            entry["exception"] = self.formatException(record.exc_info)
        return json.dumps(entry, default=str, sort_keys=True)


class RequestIdFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if not hasattr(record, "request_id"):
            record.request_id = getattr(g, "request_id", "-") if g else "-"
        return True


def configure_logging(app: Flask, level: str) -> logging.Handler:
    handler = logging.StreamHandler(stream=sys.stdout)
    handler.setFormatter(JsonFormatter())
    handler.addFilter(RequestIdFilter())

    resolved = getattr(logging, level.upper(), logging.INFO)
    app.logger.handlers = [handler]
    app.logger.setLevel(resolved)

    engine_logger = logging.getLogger("he")
    engine_logger.handlers = [handler]
    engine_logger.setLevel(resolved)
    engine_logger.propagate = False
    return handler


def register_error_handlers(app: Flask) -> None:
    @app.errorhandler(AwanaError)
    def _awana_error(error: AwanaError):
        return jsonify(error.to_dict()), error.status_code

    @app.errorhandler(HTTPException)
    def _http(error: HTTPException):
        return (
            jsonify(
                {
                    "error": {
                        "code": (error.name or "http_error").lower().replace(" ", "_"),
                        "message": error.description or "Request failed.",
                    }
                }
            ),
            error.code or 500,
        )

    @app.errorhandler(Exception)
    def _unhandled(error: Exception):
        # The message is generic on purpose: an exception string from a crypto
        # library can carry buffer contents, and every buffer here is ciphertext.
        app.logger.exception(
            "unhandled error", extra={"event": "engine.unhandled"}, exc_info=error
        )
        return (
            jsonify(
                {
                    "error": {
                        "code": "internal_error",
                        "message": "The request could not be completed.",
                        "request_id": getattr(g, "request_id", None),
                    }
                }
            ),
            500,
        )


def create_app(config: Config | None = None, **overrides: Any) -> Flask:
    config = config or load_config()
    app = Flask(__name__)
    app.config.update(config.as_flask())
    app.config.update(
        SERVICE_TOKEN=config.service_token,
        DECRYPTION_SERVICE_URL=config.decryption_service_url,
        HE_BACKEND=config.backend,
        MAX_BATCH_LINES=config.max_batch_lines,
        MAX_CIPHERTEXT_BYTES=config.max_ciphertext_bytes,
        APP_ENVIRONMENT=config.environment,
    )
    app.config.update(overrides)

    configure_logging(app, config.log_level)

    backend = create_backend(
        config.backend,
        worker_path=config.sealbridge_worker or None,
        timeout_seconds=float(config.evaluation_timeout_seconds),
    )
    engine = HeEngine(
        backend,
        decryption_service_url=app.config["DECRYPTION_SERVICE_URL"],
        service_token=app.config["SERVICE_TOKEN"],
        key_fetch_timeout_seconds=config.key_fetch_timeout_seconds,
        key_refresh_cooldown_seconds=config.key_refresh_cooldown_seconds,
        max_batch_lines=app.config["MAX_BATCH_LINES"],
        max_ciphertext_bytes=app.config["MAX_CIPHERTEXT_BYTES"],
        logger=logging.getLogger("he.engine"),
    )
    app.extensions["he_engine"] = engine
    # The SEAL backend owns a child process; leaving it behind would leak a Node
    # process per reload during development.
    atexit.register(engine.close)

    register_error_handlers(app)
    app.register_blueprint(he_bp)

    @app.before_request
    def _assign_request_id() -> None:
        g.request_id = request.headers.get("X-Request-Id") or secrets.token_hex(8)
        g.started_at = time.perf_counter()

    @app.after_request
    def _finalise(response):
        response.headers["X-Request-Id"] = getattr(g, "request_id", "-")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        started_at = getattr(g, "started_at", None)
        app.logger.info(
            "%s %s -> %s",
            request.method,
            request.path,
            response.status_code,
            extra={
                "event": "http.request",
                "method": request.method,
                "path": request.path,
                "status": response.status_code,
                "duration_ms": (
                    round((time.perf_counter() - started_at) * 1000.0, 3)
                    if started_at is not None
                    else None
                ),
                "request_bytes": request.content_length or 0,
                "response_bytes": response.calculate_content_length() or 0,
            },
        )
        return response


    # Behind the platform's TLS terminator in production. Off unless
    # TRUSTED_PROXY_HOPS says a proxy is genuinely in front, because
    # X-Forwarded-* is spoofable by anything that reaches the socket directly.
    hops = apply_proxy_fix(app)
    if hops:
        app.logger.info("trusting %d reverse-proxy hop(s) for scheme and client IP", hops)

    return app
