"""Application factory for the Finance Decryption Service.

The logging setup is stricter than the API's. This process is the one place
where a plaintext salary legitimately exists in memory, so a stack trace or a
request dump escaping into a log file would defeat the whole architecture: the
unhandled-exception handler returns a fixed sentence, and the log formatter
never receives a request body.
"""

from __future__ import annotations

import logging
import os
import sys
from typing import Any

from flask import Flask, g, jsonify, request
from sqlalchemy.exc import IntegrityError, OperationalError
from werkzeug.exceptions import HTTPException

from app.config import Config, load_config
from app.models import db_session, init_engine, shutdown_session
from app.routes import bp, health_bp
from awana_common.errors import AwanaError
from awana_common.proxy import apply_proxy_fix


def configure_logging(app: Flask) -> None:
    handler = logging.StreamHandler(stream=sys.stdout)
    handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s [decryption-service] %(message)s")
    )
    app.logger.handlers = [handler]
    app.logger.setLevel(logging.DEBUG if app.config["DEBUG"] else logging.INFO)


def register_error_handlers(app: Flask) -> None:
    @app.errorhandler(AwanaError)
    def _awana_error(error: AwanaError):
        return jsonify(error.to_dict()), error.status_code

    @app.errorhandler(IntegrityError)
    def _integrity(error: IntegrityError):
        app.logger.warning("integrity error on %s", request.path)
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
        app.logger.error("bank database unavailable")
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
        # Neither the message nor the log line may carry the exception text: in
        # this process an exception string can contain a decrypted figure.
        app.logger.error("unhandled %s on %s", type(error).__name__, request.path)
        return (
            jsonify(
                {
                    "error": {
                        "code": "internal_error",
                        "message": "The request could not be completed.",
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
        DATABASE_URL=config.database_url,
        SERVICE_TOKEN=config.service_token,
        BANK_SIM_URL=config.bank_sim_url,
        BANK_SIM_TOKEN=config.bank_sim_token,
        UPSTREAM_TIMEOUT_SECONDS=config.upstream_timeout_seconds,
        SEAL_TIMEOUT_SECONDS=config.seal_timeout_seconds,
        MAX_BATCH_LINES=config.max_batch_lines,
        PAYMENT_CURRENCY=config.payment_currency,
        ORGANISATION_NAME=config.organisation_name,
        APP_ENVIRONMENT=config.environment,
    )
    app.config.update(overrides)

    configure_logging(app)
    init_engine(app.config["DATABASE_URL"], echo=config.sql_echo)

    register_error_handlers(app)
    app.register_blueprint(health_bp)
    app.register_blueprint(bp)

    # No CORS: nothing in a browser talks to this service. Its only clients are
    # the payroll API and, at release time, the external bank.
    @app.after_request
    def _finalise(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'"
        )
        try:
            if response.status_code < 400 and "db_session" in g:
                db_session().commit()
        except Exception:  # noqa: BLE001 - surfaced by the error handlers
            db_session().rollback()
            raise
        return response

    @app.teardown_request
    def _teardown(exception: BaseException | None = None) -> None:
        shutdown_session(exception)

    _bootstrap_first_key(app)


    # Behind the platform's TLS terminator in production. Off unless
    # TRUSTED_PROXY_HOPS says a proxy is genuinely in front, because
    # X-Forwarded-* is spoofable by anything that reaches the socket directly.
    hops = apply_proxy_fix(app)
    if hops:
        app.logger.info("trusting %d reverse-proxy hop(s) for scheme and client IP", hops)

    return app


def _bootstrap_first_key(app: Flask) -> None:
    """Generate the founding CKKS key version if the keystore is empty.

    The report puts key generation inside this service and nowhere else, so a
    fresh deployment has to mint its own context before the HR browser can
    encrypt anything. Doing it here rather than in a seed script keeps the
    secret key out of every other process, including the one that seeds the
    application database.

    Set AUTO_BOOTSTRAP_KEY=0 to require an explicit POST /v1/keys/rotate, which
    is what a deployment backed by an HSM would do.
    """
    if os.environ.get("AUTO_BOOTSTRAP_KEY", "1").strip().lower() in {"0", "false", "no"}:
        return

    from app import keystore
    from app.models import SessionLocal

    session = SessionLocal()
    try:
        if keystore.active_version(session) is not None:
            return
        app.logger.info("no active CKKS key version; generating the first one")
        version = keystore.generate_key_version(
            session, actor="system:bootstrap", reason="initial key generation"
        )
        session.commit()
        app.logger.info(
            "generated CKKS key version %s (context %s)",
            version.key_version_uid,
            version.context_fingerprint,
        )
    except Exception:  # noqa: BLE001 - a start-up failure here must not be fatal
        session.rollback()
        app.logger.exception(
            "could not generate the initial CKKS key version; "
            "POST /v1/keys/rotate to create one"
        )
    finally:
        session.close()
        SessionLocal.remove()
