"""Liveness, environment metadata and the browser's crypto bootstrap.

`/api/v1/system/crypto-context` is the only route in the application API that
relays CKKS key material, and it relays exactly what the HR browser needs to
*encrypt*: the context parameters and the public key. The response is screened
for anything shaped like a secret key before it leaves this process, so a
misconfigured or compromised decryption service cannot turn this proxy into a
secret-key distribution channel (build contract section 0.2).
"""

from __future__ import annotations

import re
from typing import Any

from flask import Blueprint, current_app, jsonify
from sqlalchemy import select, text

from app import clients
from app.extensions import db_session
from app.models import Role
from app.security import authenticated, current_user, roles_payload
from awana_common.errors import AwanaError

bp = Blueprint("system", __name__)

SERVICE_NAME = "awanasecure-payroll-api"
SERVICE_VERSION = "1.0.0"

#: Field names that must never appear in anything this service relays. The
#: match is on the *name*, deliberately loose, because the cost of a false
#: positive is a failed request while the cost of a false negative is the
#: secret key leaving the Finance Decryption Service.
_SECRET_KEY_NAME = re.compile(r"secret|private|_sk\b|\bsk_", re.IGNORECASE)

#: Exactly the fields of build contract section 8, `GET /v1/keys/active`.
_CONTEXT_FIELDS = (
    "key_version_uid",
    "params_b64",
    "public_key_b64",
    "context_fingerprint",
    "public_key_fingerprint",
    "packing_version",
    "params",
)


class SecretKeyLeak(AwanaError):
    """The upstream response carried a field named like a secret key."""

    status_code = 502
    code = "secret_key_leak"


def assert_no_secret_key(payload: Any, path: str = "$") -> None:
    """Refuses to relay a structure carrying a secret-key-shaped field name."""
    if isinstance(payload, dict):
        for key, value in payload.items():
            if _SECRET_KEY_NAME.search(str(key)):
                raise SecretKeyLeak(
                    "The key service returned a field this API is not permitted "
                    "to relay. The request was refused.",
                    details={"field": f"{path}.{key}"},
                )
            assert_no_secret_key(value, f"{path}.{key}")
    elif isinstance(payload, (list, tuple)):
        for index, value in enumerate(payload):
            assert_no_secret_key(value, f"{path}[{index}]")


def _database_state() -> str:
    try:
        session = db_session()
        session.execute(text("SELECT 1"))
        return "up"
    except Exception as exc:  # noqa: BLE001 - a probe reports, it does not raise
        # The exception text can carry the connection string, so only the type
        # is safe to log.
        current_app.logger.warning(
            "health probe could not reach the database (%s)", type(exc).__name__
        )
        try:
            db_session().rollback()
        except Exception:  # noqa: BLE001 - already degraded
            pass
        return "down"


@bp.get("/health")
def health():
    """Public liveness probe. No authentication, no data, no secrets."""
    return (
        jsonify(
            {
                "status": "ok",
                "service": SERVICE_NAME,
                "version": SERVICE_VERSION,
                "database": _database_state(),
            }
        ),
        200,
    )


@bp.get("/api/v1/system/info")
@authenticated
def info():
    session = db_session()
    user = current_user()
    roles = session.execute(select(Role).order_by(Role.id.asc())).scalars().all()
    return (
        jsonify(
            {
                "service": SERVICE_NAME,
                "version": SERVICE_VERSION,
                "environment": current_app.config.get("APP_ENVIRONMENT", "development"),
                "roles": roles_payload(roles),
                "your_role": user.role.code,
            }
        ),
        200,
    )


@bp.get("/api/v1/system/crypto-context")
@authenticated
def crypto_context():
    """Context parameters and PUBLIC key, so the browser can encrypt."""
    body = clients.decryption_service().active_key()
    assert_no_secret_key(body)

    if not body.get("public_key_b64") or not body.get("params_b64"):
        raise SecretKeyLeak(
            "The key service did not publish usable public key material.",
            code="crypto_context_unavailable",
        )

    return jsonify({field: body.get(field) for field in _CONTEXT_FIELDS}), 200
