"""HTTP surface of the HE processing engine (build contract section 7).

There is no JWT here and no user identity: this tier is not user-facing. The
only caller is the payroll API, which authenticates with the shared
``X-Service-Token``. Authorisation of the *human* who started the computation
was decided by the API before the call was made.
"""

from __future__ import annotations

import hmac
from functools import wraps
from typing import Any, Callable

from flask import Blueprint, current_app, jsonify, request

from awana_common.errors import UnauthorizedError, ValidationError

from app.engine import HeEngine

bp = Blueprint("he", __name__)

#: Matches payroll_batch.batch_uid / key_version.key_version_uid in the schema.
_MAX_BATCH_UID = 40
_MAX_KEY_VERSION_UID = 64


def engine() -> HeEngine:
    return current_app.extensions["he_engine"]


def require_service_token(view: Callable) -> Callable:
    """Constant-time check of the shared service token on every /v1 route."""

    @wraps(view)
    def wrapper(*args: Any, **kwargs: Any):
        presented = request.headers.get("X-Service-Token", "")
        expected = current_app.config["SERVICE_TOKEN"]
        if not hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8")):
            current_app.logger.warning(
                "rejected a call without a valid service token",
                extra={
                    "event": "auth.service_token_rejected",
                    "path": request.path,
                    "remote_addr": request.remote_addr,
                    "presented": bool(presented),
                },
            )
            # One shape for both "missing" and "wrong": nothing here should tell
            # a caller which half of the check it failed.
            raise UnauthorizedError(
                "A valid X-Service-Token header is required.",
                code="service_token_invalid",
            )
        return view(*args, **kwargs)

    return wrapper


def _text(payload: dict[str, Any], name: str, *, required: bool, limit: int) -> str | None:
    value = payload.get(name)
    if value is None or value == "":
        if required:
            raise ValidationError(f"{name} is required.", code="missing_field")
        return None
    if not isinstance(value, str):
        raise ValidationError(f"{name} must be a string.", code="invalid_field")
    value = value.strip()
    if not value:
        if required:
            raise ValidationError(f"{name} is required.", code="missing_field")
        return None
    if len(value) > limit:
        raise ValidationError(
            f"{name} must be at most {limit} characters.", code="invalid_field"
        )
    return value


@bp.get("/health")
def health():
    """Liveness. Deliberately unauthenticated and never touches the key service."""
    report = engine().health()
    return jsonify(report), 503 if report["status"] != "ok" else 200


@bp.get("/v1/context")
@require_service_token
def context():
    return jsonify(engine().context()), 200


@bp.post("/v1/compute/net-pay")
@require_service_token
def compute_net_pay():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValidationError(
            "A JSON object body is required.", code="invalid_request_body"
        )

    key_version_uid = _text(
        payload, "key_version_uid", required=True, limit=_MAX_KEY_VERSION_UID
    )
    batch_uid = _text(payload, "batch_uid", required=False, limit=_MAX_BATCH_UID)

    lines = payload.get("lines")
    if not isinstance(lines, list):
        raise ValidationError("lines must be an array.", code="invalid_field")

    # The engine owns every check that has to look at ciphertext, so no
    # ciphertext value is ever handled at this layer.
    result = engine().compute_net_pay(
        key_version_uid or "", lines, batch_uid=batch_uid
    )
    return jsonify(result), 200
