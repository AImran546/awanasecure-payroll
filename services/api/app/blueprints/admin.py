"""System Administrator surface: identities, key *metadata* and the journal.

What is absent from this file is as deliberate as what is present. The System
Administrator runs the platform but is not a payroll participant: there is no
route here that reads `payroll_line.packed_components_ct`, no route that reads
`payroll_batch.aggregate_total_ct`, and nothing that can ask the Finance
Decryption Service for key bytes. `POST /key-versions/rotate` drives the
rotation and then records the *metadata* the new version publishes; the secret
key is created, sealed and kept inside the decryption service and never crosses
this boundary (build contract invariants 0.2 and Table 4.1).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from flask import Blueprint, jsonify, request
from sqlalchemy import Select, func, select
from sqlalchemy.orm import joinedload

from app import audit, clients
from app.blueprints.system import assert_no_secret_key
from app.extensions import db_session
from app.models import (
    APPLICATION_ROLES,
    AppUser,
    AuditLog,
    KeyStatus,
    KeyVersion,
    PayrollBatch,
    Role,
    RoleCode,
)
from app.security import (
    current_user,
    hash_password,
    require_roles,
    revoke_all_for_user,
    role_by_code,
    roles_payload,
    utcnow,
    validate_password_strength,
)
from awana_common.canonical import sha256_hex
from awana_common.errors import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    UpstreamError,
    ValidationError,
)
from awana_common.slots import PACKING_VERSION

bp = Blueprint("admin", __name__, url_prefix="/api/v1/admin")

_USERNAME_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{1,48})[a-z0-9]$")
_EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s.]+(?:\.[^@\s.]+)+$")

_ASSIGNABLE_ROLES = frozenset(role.value for role in APPLICATION_ROLES)

MAX_PAGE_SIZE = 200
DEFAULT_PAGE_SIZE = 50


# -- request helpers -------------------------------------------------------


def _body() -> dict[str, Any]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValidationError("A JSON object body is required.", code="invalid_body")
    return payload


def _text(
    body: dict[str, Any],
    field: str,
    *,
    required: bool = True,
    max_length: int = 120,
) -> str | None:
    if field not in body:
        if required:
            raise ValidationError(f"{field} is required.", code="missing_field")
        return None
    value = body.get(field)
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string.", code="invalid_field")
    value = value.strip()
    if required and not value:
        raise ValidationError(f"{field} is required.", code="missing_field")
    if len(value) > max_length:
        raise ValidationError(
            f"{field} must be {max_length} characters or fewer.", code="invalid_field"
        )
    return value


def _pagination() -> tuple[int, int]:
    def _positive(name: str, default: int, maximum: int) -> int:
        raw = request.args.get(name)
        if raw is None or raw.strip() == "":
            return default
        try:
            value = int(raw)
        except ValueError as exc:
            raise ValidationError(f"{name} must be an integer.", code="invalid_query") from exc
        if value < 1:
            raise ValidationError(f"{name} must be at least 1.", code="invalid_query")
        return min(value, maximum)

    return _positive("page", 1, 100_000), _positive("per_page", DEFAULT_PAGE_SIZE, MAX_PAGE_SIZE)


def _timestamp(name: str) -> datetime | None:
    raw = request.args.get(name)
    if raw is None or raw.strip() == "":
        return None
    try:
        parsed = datetime.fromisoformat(raw.strip())
    except ValueError as exc:
        raise ValidationError(
            f"{name} must be an ISO-8601 date or timestamp.", code="invalid_query"
        ) from exc
    # A bare date is read as midnight UTC rather than midnight "wherever the
    # server happens to run", so the same query means the same thing anywhere.
    return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _count(query: Select) -> int:
    session = db_session()
    return session.execute(
        select(func.count()).select_from(query.order_by(None).subquery())
    ).scalar_one()


# -- serialisation ---------------------------------------------------------


def _user_payload(user: AppUser) -> dict[str, Any]:
    """Never includes the password hash or any signing key material."""
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "full_name": user.full_name,
        "role_code": user.role.code,
        "role_name": user.role.name,
        "active": user.active,
        "failed_login_count": user.failed_login_count,
        "locked_until": _iso(user.locked_until),
        "last_login_at": _iso(user.last_login_at),
        "password_changed_at": _iso(user.password_changed_at),
        "has_signing_key": bool(user.signing_public_key and user.signing_key_wrapped),
        "created_at": _iso(user.created_at),
        "updated_at": _iso(user.updated_at),
    }


def _key_version_payload(version: KeyVersion) -> dict[str, Any]:
    """Metadata straight from `key_version`. This table holds no key bytes."""
    return {
        "id": version.id,
        "key_version_uid": version.key_version_uid,
        "status": version.status,
        "public_key_fingerprint": version.public_key_fingerprint,
        "context_fingerprint": version.context_fingerprint,
        "evaluation_key_ref": version.evaluation_key_ref,
        "params_sha256": version.params_sha256,
        "packing_version": version.packing_version,
        "created_at": _iso(version.created_at),
        "retired_at": _iso(version.retired_at),
        "rotated_by_user_id": version.rotated_by_user_id,
        "notes": version.notes,
    }


def _audit_payload(entry: AuditLog) -> dict[str, Any]:
    return {
        "seq": entry.seq,
        "action": entry.action,
        "outcome": entry.outcome,
        "actor_user_id": entry.actor_user_id,
        "actor_username": entry.actor_username,
        "actor_role": entry.actor_role,
        "entity_type": entry.entity_type,
        "entity_id": entry.entity_id,
        "batch_id": entry.batch_id,
        "detail": entry.detail or {},
        "request_id": entry.request_id,
        "ip_address": entry.ip_address,
        "prev_hash": entry.prev_hash,
        "entry_hash": entry.entry_hash,
        "created_at": _iso(entry.created_at),
    }


def _load_user(user_id: int) -> AppUser:
    session = db_session()
    user = session.execute(
        select(AppUser).options(joinedload(AppUser.role)).where(AppUser.id == user_id)
    ).scalar_one_or_none()
    if user is None:
        raise NotFoundError("No such user.", code="user_not_found")
    return user


def _assert_assignable(role_code: str) -> str:
    if role_code not in _ASSIGNABLE_ROLES:
        # bank_admin lives in the external bank simulator, outside this trust
        # boundary, and is never a valid identity for the payroll API.
        raise ValidationError(
            "That role cannot be assigned in this application.",
            code="role_not_assignable",
            details={"assignable_roles": sorted(_ASSIGNABLE_ROLES)},
        )
    return role_code


# -- users -----------------------------------------------------------------


@bp.get("/users")
@require_roles(RoleCode.SYSTEM_ADMINISTRATOR)
def list_users():
    session = db_session()
    page, per_page = _pagination()

    query = select(AppUser).options(joinedload(AppUser.role)).join(AppUser.role)

    role_code = request.args.get("role")
    if role_code:
        query = query.where(Role.code == role_code)

    active = request.args.get("active")
    if active is not None and active.strip() != "":
        query = query.where(AppUser.active.is_(active.strip().lower() in {"1", "true", "yes"}))

    search = (request.args.get("q") or "").strip()
    if search:
        pattern = f"%{search}%"
        query = query.where(
            AppUser.username.ilike(pattern)
            | AppUser.full_name.ilike(pattern)
            | AppUser.email.ilike(pattern)
        )

    total = _count(query)
    rows = (
        session.execute(
            query.order_by(AppUser.username.asc())
            .offset((page - 1) * per_page)
            .limit(per_page)
        )
        .scalars()
        .all()
    )

    return (
        jsonify(
            {
                "items": [_user_payload(row) for row in rows],
                "page": page,
                "per_page": per_page,
                "total": total,
            }
        ),
        200,
    )


@bp.post("/users")
@require_roles(RoleCode.SYSTEM_ADMINISTRATOR)
def create_user():
    body = _body()
    session = db_session()

    username = (_text(body, "username", max_length=50) or "").lower()
    if not _USERNAME_PATTERN.match(username):
        raise ValidationError(
            "username must be 3-50 characters of lower-case letters, digits, "
            "dot, dash or underscore, and must start and end with a letter or digit.",
            code="invalid_username",
        )

    email = (_text(body, "email", max_length=120) or "").lower()
    if not _EMAIL_PATTERN.match(email):
        raise ValidationError("email is not a valid address.", code="invalid_email")

    full_name = _text(body, "full_name", max_length=120) or ""
    role_code = _assert_assignable(_text(body, "role_code", max_length=40) or "")

    password = body.get("password")
    if not isinstance(password, str):
        raise ValidationError("password must be a string.", code="invalid_field")
    validate_password_strength(password)

    clash = session.execute(
        select(AppUser.id).where(
            (AppUser.username == username) | (AppUser.email == email)
        )
    ).first()
    if clash is not None:
        raise ConflictError(
            "That username or email address is already in use.", code="user_exists"
        )

    role = role_by_code(session, role_code)
    user = AppUser(
        username=username,
        email=email,
        full_name=full_name,
        password_hash=hash_password(password),
        role_id=role.id,
        active=bool(body.get("active", True)),
        password_changed_at=utcnow(),
    )
    session.add(user)
    session.flush()

    audit.record(
        session,
        action="admin.user_created",
        entity_type="app_user",
        entity_id=user.id,
        detail={"username": user.username, "role_code": role.code, "active": user.active},
    )

    # Re-read through the relationship so the response carries the role name.
    return jsonify(_user_payload(_load_user(user.id))), 201


@bp.get("/users/<int:user_id>")
@require_roles(RoleCode.SYSTEM_ADMINISTRATOR)
def get_user(user_id: int):
    return jsonify(_user_payload(_load_user(user_id))), 200


@bp.patch("/users/<int:user_id>")
@require_roles(RoleCode.SYSTEM_ADMINISTRATOR)
def update_user(user_id: int):
    body = _body()
    session = db_session()
    actor = current_user()
    user = _load_user(user_id)

    changes: dict[str, Any] = {}

    full_name = _text(body, "full_name", required=False, max_length=120)
    if full_name is not None and full_name != user.full_name:
        if not full_name:
            raise ValidationError("full_name cannot be empty.", code="invalid_field")
        user.full_name = full_name
        changes["full_name"] = full_name

    email = _text(body, "email", required=False, max_length=120)
    if email is not None:
        email = email.lower()
        if not _EMAIL_PATTERN.match(email):
            raise ValidationError("email is not a valid address.", code="invalid_email")
        if email != user.email:
            clash = session.execute(
                select(AppUser.id).where(AppUser.email == email, AppUser.id != user.id)
            ).first()
            if clash is not None:
                raise ConflictError(
                    "That email address is already in use.", code="email_exists"
                )
            user.email = email
            changes["email"] = email

    revoked = 0
    role_code = _text(body, "role_code", required=False, max_length=40)
    if role_code is not None and role_code != user.role.code:
        _assert_assignable(role_code)
        if user.id == actor.id:
            # An administrator who can demote themselves can lock every
            # administrator out of the platform in one request.
            raise ForbiddenError(
                "You cannot change your own role.", code="self_role_change"
            )
        previous = user.role.code
        role = role_by_code(session, role_code)
        user.role_id = role.id
        # The role sits inside every issued token; end the sessions that still
        # carry the old one rather than waiting for them to expire.
        revoked = revoke_all_for_user(session, user.id)
        changes["role_code"] = {"from": previous, "to": role.code}

    if not changes:
        return jsonify(_user_payload(_load_user(user.id))), 200

    audit.record(
        session,
        action="admin.user_updated",
        entity_type="app_user",
        entity_id=user.id,
        detail={
            "username": user.username,
            "changes": changes,
            "sessions_revoked": revoked,
        },
    )
    session.flush()
    return jsonify(_user_payload(_load_user(user.id))), 200


@bp.post("/users/<int:user_id>/disable")
@require_roles(RoleCode.SYSTEM_ADMINISTRATOR)
def disable_user(user_id: int):
    session = db_session()
    actor = current_user()
    user = _load_user(user_id)

    if user.id == actor.id:
        raise ForbiddenError(
            "You cannot disable your own account.", code="self_disable"
        )

    if not user.active:
        raise ConflictError("That account is already disabled.", code="already_disabled")

    user.active = False
    revoked = revoke_all_for_user(session, user.id)

    audit.record(
        session,
        action="admin.user_disabled",
        entity_type="app_user",
        entity_id=user.id,
        detail={"username": user.username, "sessions_revoked": revoked},
    )
    return jsonify({**_user_payload(user), "sessions_revoked": revoked}), 200


@bp.post("/users/<int:user_id>/enable")
@require_roles(RoleCode.SYSTEM_ADMINISTRATOR)
def enable_user(user_id: int):
    session = db_session()
    user = _load_user(user_id)

    if user.active:
        raise ConflictError("That account is already enabled.", code="already_enabled")

    user.active = True
    user.failed_login_count = 0
    user.locked_until = None

    audit.record(
        session,
        action="admin.user_enabled",
        entity_type="app_user",
        entity_id=user.id,
        detail={"username": user.username},
    )
    return jsonify(_user_payload(user)), 200


# -- roles -----------------------------------------------------------------


@bp.get("/roles")
@require_roles(RoleCode.SYSTEM_ADMINISTRATOR)
def list_roles():
    session = db_session()
    roles = session.execute(select(Role).order_by(Role.id.asc())).scalars().all()
    return (
        jsonify(
            {
                "items": roles_payload(roles),
                "assignable": sorted(_ASSIGNABLE_ROLES),
            }
        ),
        200,
    )


# -- key versions ----------------------------------------------------------


@bp.get("/key-versions")
@require_roles(RoleCode.SYSTEM_ADMINISTRATOR)
def list_key_versions():
    session = db_session()
    versions = (
        session.execute(select(KeyVersion).order_by(KeyVersion.created_at.desc()))
        .scalars()
        .all()
    )
    return jsonify({"items": [_key_version_payload(v) for v in versions]}), 200


def _required_upstream(result: dict[str, Any], field: str) -> str:
    value = result.get(field)
    if not isinstance(value, str) or not value.strip():
        raise UpstreamError(
            "The key service did not publish complete metadata for the new key "
            "version, so the rotation was not recorded.",
            code="rotation_metadata_incomplete",
            details={"missing_field": field},
        )
    return value.strip()


@bp.post("/key-versions/rotate")
@require_roles(RoleCode.SYSTEM_ADMINISTRATOR)
def rotate_key_version():
    body = _body()
    reason = _text(body, "reason", max_length=500) or ""
    session = db_session()
    actor = current_user()

    result = clients.decryption_service().rotate_key(actor=actor.username, reason=reason)
    # The rotation response is public material by contract; screen it anyway,
    # because this process must never become a path for a secret key.
    assert_no_secret_key(result)

    key_version_uid = _required_upstream(result, "key_version_uid")
    public_key_fingerprint = _required_upstream(result, "public_key_fingerprint")
    context_fingerprint = _required_upstream(result, "context_fingerprint")
    packing_version = _required_upstream(result, "packing_version")

    if packing_version != PACKING_VERSION:
        raise UpstreamError(
            "The key service published a key for a different packing version.",
            code="packing_version_mismatch",
            details={"expected": PACKING_VERSION, "received": packing_version},
        )

    if session.execute(
        select(KeyVersion.id).where(KeyVersion.key_version_uid == key_version_uid)
    ).first() is not None:
        raise ConflictError(
            "That key version is already recorded.", code="key_version_exists"
        )

    params_sha256 = result.get("params_sha256")
    if not isinstance(params_sha256, str) or not params_sha256.strip():
        # Derived over the serialised parameter blob exactly as published, so
        # any tier can recompute it from `params_b64` alone.
        params_sha256 = sha256_hex(_required_upstream(result, "params_b64").encode("ascii"))

    evaluation_key_ref = result.get("evaluation_key_ref")
    if not isinstance(evaluation_key_ref, str) or not evaluation_key_ref.strip():
        evaluation_key_ref = f"{key_version_uid}/evaluation"

    now = utcnow()
    previous = session.execute(
        select(KeyVersion).where(KeyVersion.status == KeyStatus.ACTIVE.value)
    ).scalar_one_or_none()
    if previous is not None:
        previous.status = KeyStatus.RETIRED.value
        previous.retired_at = now
        # `uq_key_version_single_active` is a partial unique index, so the
        # retirement has to reach the database before the new active row does.
        session.flush()

    version = KeyVersion(
        key_version_uid=key_version_uid,
        public_key_fingerprint=public_key_fingerprint,
        context_fingerprint=context_fingerprint,
        evaluation_key_ref=evaluation_key_ref.strip(),
        params_sha256=params_sha256.strip(),
        packing_version=packing_version,
        status=KeyStatus.ACTIVE.value,
        rotated_by_user_id=actor.id,
        notes=reason,
    )
    session.add(version)
    session.flush()

    audit.record(
        session,
        action="key.rotated",
        entity_type="key_version",
        entity_id=version.key_version_uid,
        detail={
            "reason": reason,
            "previous_key_version_uid": (
                previous.key_version_uid if previous is not None else None
            ),
            "public_key_fingerprint": public_key_fingerprint,
            "context_fingerprint": context_fingerprint,
            "packing_version": packing_version,
        },
    )

    return (
        jsonify(
            {
                "active": _key_version_payload(version),
                "retired": _key_version_payload(previous) if previous is not None else None,
                # Batches signed under the old version keep pointing at it, so
                # they stay decryptable after this rotation (contract section 8).
                "retained_for_historical_batches": previous is not None,
            }
        ),
        201,
    )


# -- audit journal ---------------------------------------------------------


@bp.get("/audit")
@require_roles(RoleCode.SYSTEM_ADMINISTRATOR)
def list_audit():
    session = db_session()
    page, per_page = _pagination()
    query = select(AuditLog)

    action = (request.args.get("action") or "").strip()
    if action:
        query = query.where(AuditLog.action == action)

    action_prefix = (request.args.get("action_prefix") or "").strip()
    if action_prefix:
        query = query.where(AuditLog.action.startswith(action_prefix))

    outcome = (request.args.get("outcome") or "").strip()
    if outcome:
        query = query.where(AuditLog.outcome == outcome)

    batch_uid = (request.args.get("batch_uid") or "").strip()
    if batch_uid:
        batch_id = session.execute(
            select(PayrollBatch.id).where(PayrollBatch.batch_uid == batch_uid)
        ).scalar_one_or_none()
        if batch_id is None:
            raise NotFoundError("No such payroll batch.", code="batch_not_found")
        query = query.where(AuditLog.batch_id == batch_id)

    raw_batch_id = request.args.get("batch_id")
    if raw_batch_id is not None and raw_batch_id.strip() != "":
        try:
            query = query.where(AuditLog.batch_id == int(raw_batch_id))
        except ValueError as exc:
            raise ValidationError(
                "batch_id must be an integer.", code="invalid_query"
            ) from exc

    actor = (request.args.get("actor") or "").strip()
    if actor:
        # Accepts a numeric user id or a username; the journal keeps the
        # username even after the account is gone.
        if actor.isdigit():
            query = query.where(AuditLog.actor_user_id == int(actor))
        else:
            query = query.where(AuditLog.actor_username == actor)

    date_from = _timestamp("date_from")
    if date_from is not None:
        query = query.where(AuditLog.created_at >= date_from)

    date_to = _timestamp("date_to")
    if date_to is not None:
        query = query.where(AuditLog.created_at <= date_to)

    total = _count(query)
    rows = (
        session.execute(
            query.order_by(AuditLog.seq.desc()).offset((page - 1) * per_page).limit(per_page)
        )
        .scalars()
        .all()
    )

    return (
        jsonify(
            {
                "items": [_audit_payload(row) for row in rows],
                "page": page,
                "per_page": per_page,
                "total": total,
            }
        ),
        200,
    )


@bp.get("/audit/verify")
@require_roles(RoleCode.SYSTEM_ADMINISTRATOR)
def verify_audit():
    session = db_session()
    limit = request.args.get("limit")
    parsed_limit: int | None = None
    if limit is not None and limit.strip() != "":
        try:
            parsed_limit = int(limit)
        except ValueError as exc:
            raise ValidationError("limit must be an integer.", code="invalid_query") from exc
        if parsed_limit < 1:
            raise ValidationError("limit must be at least 1.", code="invalid_query")

    return jsonify(audit.verify_chain(session, limit=parsed_limit)), 200
