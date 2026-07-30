"""Application factory for the payroll API."""

from __future__ import annotations

import logging
import re
import secrets
import sys
from typing import Any

from flask import Flask, g, jsonify, request
from flask_cors import CORS
from flask_jwt_extended.exceptions import JWTExtendedException
from jwt.exceptions import PyJWTError
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm.exc import StaleDataError
from werkzeug.exceptions import HTTPException

from app.config import Config, load_config
from app.extensions import db_session, init_engine, jwt, limiter, shutdown_session
from awana_common.envelope import EnvelopeCipher
from awana_common.errors import AwanaError
from awana_common.proxy import apply_proxy_fix

#: Anything matching these keys is scrubbed before a request is logged. The
#: application must never write a salary component or a credential to a log.
_REDACT_KEYS = re.compile(
    r"(password|passphrase|secret|token|components|packed_components|"
    r"ciphertext|signature|basic|allowance|bonus|net_pay|gross_pay|pcb)",
    re.IGNORECASE,
)


def redact(payload: Any) -> Any:
    if isinstance(payload, dict):
        return {
            key: ("[redacted]" if _REDACT_KEYS.search(str(key)) else redact(value))
            for key, value in payload.items()
        }
    if isinstance(payload, list):
        return [redact(item) for item in payload]
    if isinstance(payload, str) and len(payload) > 120:
        return f"[{len(payload)} chars]"
    return payload


def configure_logging(app: Flask) -> None:
    handler = logging.StreamHandler(stream=sys.stdout)
    handler.setFormatter(
        logging.Formatter(
            "%(asctime)s %(levelname)s [%(name)s] %(message)s "
            "request_id=%(request_id)s",
            defaults={"request_id": "-"},
        )
    )

    class RequestIdFilter(logging.Filter):
        def filter(self, record: logging.LogRecord) -> bool:
            record.request_id = getattr(g, "request_id", "-") if g else "-"
            return True

    handler.addFilter(RequestIdFilter())
    app.logger.handlers = [handler]
    app.logger.setLevel(logging.DEBUG if app.config["DEBUG"] else logging.INFO)


def register_error_handlers(app: Flask) -> None:
    @app.errorhandler(AwanaError)
    def _awana_error(error: AwanaError):
        return jsonify(error.to_dict()), error.status_code

    @app.errorhandler(StaleDataError)
    def _stale(error: StaleDataError):
        return (
            jsonify(
                {
                    "error": {
                        "code": "concurrent_modification",
                        "message": "Someone else changed this record. Reload and try again.",
                    }
                }
            ),
            409,
        )

    @app.errorhandler(IntegrityError)
    def _integrity(error: IntegrityError):
        app.logger.warning("integrity error: %s", error.orig)
        return (
            jsonify(
                {
                    "error": {
                        "code": "constraint_violated",
                        "message": "The request conflicts with an existing record.",
                    }
                }
            ),
            409,
        )

    @app.errorhandler(OperationalError)
    def _operational(error: OperationalError):
        app.logger.error("database unavailable: %s", error.orig)
        return (
            jsonify(
                {
                    "error": {
                        "code": "database_unavailable",
                        "message": "The service is temporarily unavailable.",
                    }
                }
            ),
            503,
        )

    @app.errorhandler(JWTExtendedException)
    @app.errorhandler(PyJWTError)
    def _jwt_error(error):
        return (
            jsonify(
                {
                    "error": {
                        "code": "unauthorized",
                        "message": "Your session is invalid or has expired.",
                    }
                }
            ),
            401,
        )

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
        # The message is deliberately generic: an exception string can contain a
        # SQL fragment or a value the caller is not cleared to see.
        app.logger.exception("unhandled error", exc_info=error)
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


def register_blueprints(app: Flask) -> None:
    from app.blueprints.admin import bp as admin_bp
    from app.blueprints.auth import bp as auth_bp
    from app.blueprints.employees import bp as employees_bp
    from app.blueprints.finance import bp as finance_bp
    from app.blueprints.operational import bp as operational_bp
    from app.blueprints.payroll import bp as payroll_bp
    from app.blueprints.reports import bp as reports_bp
    from app.blueprints.system import bp as system_bp

    for blueprint in (
        system_bp,
        auth_bp,
        admin_bp,
        employees_bp,
        operational_bp,
        payroll_bp,
        finance_bp,
        reports_bp,
    ):
        app.register_blueprint(blueprint)


def create_app(config: Config | None = None, **overrides: Any) -> Flask:
    config = config or load_config()
    app = Flask(__name__)
    app.config.update(config.as_flask())
    app.config.update(
        DATABASE_URL=config.database_url,
        HE_ENGINE_URL=config.he_engine_url,
        DECRYPTION_SERVICE_URL=config.decryption_service_url,
        SERVICE_TOKEN=config.service_token,
        UPSTREAM_TIMEOUT_SECONDS=config.upstream_timeout_seconds,
        STEP_UP_TTL_SECONDS=config.step_up_seconds,
        MAX_LOGIN_FAILURES=config.max_login_failures,
        LOCKOUT_MINUTES=config.lockout_minutes,
        MAX_BATCH_LINES=config.max_batch_lines,
        LOGIN_RATE_LIMIT=config.login_rate_limit,
        DEFAULT_RATE_LIMIT=config.default_rate_limit,
        APP_ENVIRONMENT=config.environment,
    )
    app.config.update(overrides)

    configure_logging(app)
    init_engine(app.config["DATABASE_URL"], echo=config.sql_echo)

    app.extensions["field_cipher"] = EnvelopeCipher.from_base64(
        config.field_encryption_key
    )

    jwt.init_app(app)
    limiter.init_app(app)
    limiter.enabled = not app.config.get("TESTING_DISABLE_RATE_LIMIT", False)
    app.config.setdefault("RATELIMIT_STORAGE_URI", config.rate_limit_storage_uri)
    app.config.setdefault("RATELIMIT_DEFAULT", config.default_rate_limit)

    CORS(
        app,
        resources={r"/api/*": {"origins": config.cors_origins}},
        supports_credentials=True,
        allow_headers=["Content-Type", "X-CSRF-TOKEN", "X-Request-Id"],
        expose_headers=["X-Request-Id"],
    )

    register_error_handlers(app)
    register_blueprints(app)

    @app.before_request
    def _assign_request_id() -> None:
        g.request_id = request.headers.get("X-Request-Id") or secrets.token_hex(8)

    @app.after_request
    def _finalise(response):
        response.headers["X-Request-Id"] = getattr(g, "request_id", "-")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        if app.config.get("JWT_COOKIE_SECURE"):
            response.headers["Strict-Transport-Security"] = (
                "max-age=31536000; includeSubDomains"
            )
        try:
            if response.status_code < 400:
                db_session().commit()
        except Exception:  # noqa: BLE001 - surfaced by the error handlers
            db_session().rollback()
            raise
        return response

    @app.teardown_request
    def _teardown(exception: BaseException | None = None) -> None:
        shutdown_session(exception)


    # Behind the platform's TLS terminator in production. Off unless
    # TRUSTED_PROXY_HOPS says a proxy is genuinely in front, because
    # X-Forwarded-* is spoofable by anything that reaches the socket directly.
    hops = apply_proxy_fix(app)
    if hops:
        app.logger.info("trusting %d reverse-proxy hop(s) for scheme and client IP", hops)

    return app
