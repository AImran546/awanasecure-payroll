"""Authentication, session rotation, step-up re-authentication and signing keys.

Three things in here are deliberate rather than incidental:

* every credential failure leaves through :func:`app.security.safe_auth_failure`,
  so "no such user", "wrong password" and "disabled account" are one response
  and one code path -- otherwise the login form is a username oracle;
* a failed login must still persist its counter increment and its journal
  entry, and the factory's ``after_request`` hook only commits responses below
  400, so those paths commit explicitly before returning;
* the signing private key is generated, wrapped and forgotten inside one
  request. It is never returned, never logged and never stored unwrapped, which
  is what makes "the HR Checker signed this" a statement about a person rather
  than about the server.
"""

from __future__ import annotations

import re
import secrets
from datetime import datetime, timedelta
from typing import Any

from flask import Blueprint, current_app, jsonify, request
from flask_jwt_extended import (
    decode_token,
    get_jwt,
    get_jwt_identity,
    jwt_required,
    set_access_cookies,
    set_refresh_cookies,
    unset_jwt_cookies,
)
from sqlalchemy import select
from sqlalchemy.orm import joinedload

from app import audit, clients
from app.extensions import db_session, limiter
from app.models import APPLICATION_ROLES, AppUser, PayrollBatch, RefreshToken, RoleCode
from app.security import (
    authenticated,
    create_step_up,
    current_user,
    hash_password,
    issue_tokens,
    load_active_refresh,
    load_user,
    needs_rehash,
    revoke_all_for_user,
    revoke_refresh_token,
    safe_auth_failure,
    utcnow,
    validate_password_strength,
    verify_password,
)
from app.workflow import TRANSITIONS
from awana_common import signing
from awana_common.errors import (
    AwanaError,
    NotFoundError,
    UnauthorizedError,
    UpstreamError,
    ValidationError,
)

bp = Blueprint("auth", __name__, url_prefix="/api/v1/auth")

_SA = RoleCode.SYSTEM_ADMINISTRATOR.value
_HR_MAKER = RoleCode.HR_MAKER.value
_HR_CHECKER = RoleCode.HR_CHECKER.value
_HR_MANAGER = RoleCode.HR_MANAGER.value
_FIN_MAKER = RoleCode.FINANCE_MAKER.value
_FIN_CHECKER = RoleCode.FINANCE_CHECKER.value
_FIN_APPROVER = RoleCode.FINANCE_APPROVER.value

#: Cosmetic only. The UI uses this to decide which navigation items to draw;
#: it is never the authorisation decision. Every route re-decides server-side
#: with ``@require_roles``, and a client that ignores this map entirely gets
#: exactly the same 403s (build contract invariant 4).
_PERMISSION_ROLES: dict[str, frozenset[str]] = {
    "admin.manage_users": frozenset({_SA}),
    "admin.manage_keys": frozenset({_SA}),
    "admin.view_audit": frozenset({_SA}),
    "employees.read": frozenset({_HR_MAKER, _HR_CHECKER, _HR_MANAGER, _SA}),
    "employees.write": frozenset({_HR_MAKER}),
    "operational.submit": frozenset({_HR_MAKER}),
    "operational.decide": frozenset({_HR_MANAGER}),
    "payroll.prepare": frozenset({_HR_MAKER}),
    "payroll.sign": frozenset({_HR_CHECKER}),
    "finance.maker_review": frozenset({_FIN_MAKER}),
    "finance.checker_approve": frozenset({_FIN_CHECKER}),
    "finance.authorise_release": frozenset({_FIN_APPROVER}),
    "reports.read": frozenset(role.value for role in APPLICATION_ROLES),
}

#: Batch actions a step-up nonce may be minted for, read off the state machine
#: so the two cannot drift.
_BATCH_STEP_UP_ACTIONS = frozenset(
    transition.action for transition in TRANSITIONS if transition.requires_step_up
)

#: ``step_up_authentication.action`` is a 60-character column, and the value
#: ends up in the audit journal.
_ACTION_PATTERN = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$")

_MAX_CREDENTIAL_LENGTH = 256

#: Verifying a throwaway hash when the username is unknown keeps the failure
#: path the same cost as the success path, so response time does not tell an
#: attacker which usernames exist.
_DECOY_HASH: str | None = None


# -- request helpers -------------------------------------------------------


def _body() -> dict[str, Any]:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise ValidationError("A JSON object body is required.", code="invalid_body")
    return payload


def _text(body: dict[str, Any], field: str, *, max_length: int = 120) -> str:
    value = body.get(field, "")
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string.", code="invalid_field")
    value = value.strip()
    if len(value) > max_length:
        raise ValidationError(
            f"{field} must be {max_length} characters or fewer.", code="invalid_field"
        )
    return value


def _secret(body: dict[str, Any], field: str) -> str:
    """Like :func:`_text` but never trims -- whitespace is part of a secret."""
    value = body.get(field, "")
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string.", code="invalid_field")
    if len(value) > _MAX_CREDENTIAL_LENGTH:
        raise ValidationError(
            f"{field} must be {_MAX_CREDENTIAL_LENGTH} characters or fewer.",
            code="invalid_field",
        )
    return value


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _login_rate_limit() -> str:
    return current_app.config["LOGIN_RATE_LIMIT"]


def _decoy_verify(password: str) -> None:
    global _DECOY_HASH
    if _DECOY_HASH is None:
        _DECOY_HASH = hash_password(secrets.token_urlsafe(32))
    verify_password(_DECOY_HASH, password)


def _permissions(role_code: str) -> dict[str, bool]:
    return {name: role_code in roles for name, roles in sorted(_PERMISSION_ROLES.items())}


def _signing_key_state(user: AppUser) -> dict[str, Any]:
    present = bool(user.signing_public_key and user.signing_key_wrapped)
    return {
        "present": present,
        "algorithm": user.signing_algorithm if present else None,
        "fingerprint": (
            signing.public_key_fingerprint(user.signing_public_key) if present else None
        ),
    }


def _user_payload(user: AppUser) -> dict[str, Any]:
    return {
        "id": user.id,
        "username": user.username,
        "full_name": user.full_name,
        "email": user.email,
        "active": user.active,
        "role": {
            "code": user.role.code,
            "name": user.role.name,
            "description": user.role.description,
            "sees_plaintext": user.role.sees_plaintext,
        },
        "last_login_at": _iso(user.last_login_at),
        "password_changed_at": _iso(user.password_changed_at),
    }


def _raw_bearer_token() -> str:
    """The encoded token exactly as it arrived, for the stored-hash comparison.

    ``JWT_TOKEN_LOCATION`` is ``["cookies", "headers"]``, so look in both. The
    hash in ``refresh_token`` is over this string; a token that verifies
    cryptographically but does not match the stored hash is not the token this
    server issued.
    """
    cookie_name = current_app.config.get("JWT_REFRESH_COOKIE_NAME", "refresh_token_cookie")
    from_cookie = request.cookies.get(cookie_name)
    if from_cookie:
        return from_cookie

    header_name = current_app.config.get("JWT_HEADER_NAME", "Authorization")
    header_type = current_app.config.get("JWT_HEADER_TYPE", "Bearer")
    raw = (request.headers.get(header_name) or "").strip()
    if header_type and raw.lower().startswith(f"{header_type.lower()} "):
        return raw[len(header_type) + 1 :].strip()
    return raw


# -- login -----------------------------------------------------------------


def _login_denied(
    *,
    reason: str,
    user: AppUser | None = None,
    attempted_username: str = "",
):
    session = db_session()
    audit.record(
        session,
        action="auth.login",
        outcome="denied",
        actor_user_id=user.id if user is not None else None,
        actor_username=(user.username if user is not None else attempted_username)[:50]
        or None,
        actor_role=user.role.code if user is not None else None,
        entity_type="app_user",
        entity_id=user.id if user is not None else None,
        detail={"reason": reason},
    )
    # A 4xx response is not committed by the factory's after_request hook, and
    # the failure counter and this journal entry must outlive the rejection.
    session.commit()
    return safe_auth_failure()


@bp.post("/login")
@limiter.limit(_login_rate_limit)
def login():
    body = _body()
    username = _text(body, "username", max_length=50)
    password = _secret(body, "password")

    session = db_session()
    user = session.execute(
        select(AppUser).options(joinedload(AppUser.role)).where(AppUser.username == username)
    ).scalar_one_or_none()

    if user is None:
        _decoy_verify(password)
        return _login_denied(reason="unknown_user", attempted_username=username)

    now = utcnow()
    if user.locked_until is not None and user.locked_until <= now:
        # The lockout has served its time; the next window starts clean.
        user.locked_until = None
        user.failed_login_count = 0

    if user.locked_until is not None:
        _decoy_verify(password)
        return _login_denied(reason="account_locked", user=user)

    if not user.active:
        _decoy_verify(password)
        return _login_denied(reason="account_disabled", user=user)

    if not verify_password(user.password_hash, password):
        user.failed_login_count += 1
        max_failures = int(current_app.config["MAX_LOGIN_FAILURES"])
        reason = "wrong_password"
        if user.failed_login_count >= max_failures:
            user.locked_until = now + timedelta(
                minutes=int(current_app.config["LOCKOUT_MINUTES"])
            )
            reason = "locked_after_repeated_failures"
        return _login_denied(reason=reason, user=user)

    user.failed_login_count = 0
    user.locked_until = None
    user.last_login_at = now
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)

    tokens = issue_tokens(session, user)
    audit.record(
        session,
        action="auth.login",
        actor_user_id=user.id,
        actor_username=user.username,
        actor_role=user.role.code,
        entity_type="app_user",
        entity_id=user.id,
        detail={"mechanism": "password"},
    )

    response = jsonify(
        {
            "user": _user_payload(user),
            "permissions": _permissions(user.role.code),
            "signing_key": _signing_key_state(user),
        }
    )
    # The tokens go into HttpOnly cookies and are deliberately absent from the
    # body: script that can read a token can exfiltrate a session.
    set_access_cookies(response, tokens["access_token"])
    set_refresh_cookies(response, tokens["refresh_token"])
    return response, 200


# -- session rotation ------------------------------------------------------


@bp.post("/refresh")
@jwt_required(refresh=True)
def refresh():
    session = db_session()
    claims = get_jwt()
    jti = str(claims.get("rjti") or "")
    if not jti:
        raise UnauthorizedError("Session is no longer valid.", code="session_revoked")

    stored = session.execute(
        select(RefreshToken).where(RefreshToken.jti == jti)
    ).scalar_one_or_none()

    if stored is not None and stored.revoked_at is not None:
        # A revoked refresh token being presented again means either theft or a
        # cloned session. Either way the safe reading is that the token has
        # left the owner's control, so every session for that user ends.
        revoked = revoke_all_for_user(session, stored.user_id)
        holder = session.execute(
            select(AppUser)
            .options(joinedload(AppUser.role))
            .where(AppUser.id == stored.user_id)
        ).scalar_one_or_none()
        audit.record(
            session,
            action="auth.refresh_reuse_detected",
            outcome="denied",
            actor_user_id=stored.user_id,
            actor_username=holder.username if holder is not None else None,
            actor_role=holder.role.code if holder is not None else None,
            entity_type="refresh_token",
            entity_id=jti,
            detail={"sessions_revoked": revoked},
        )
        session.commit()
        raise UnauthorizedError(
            "This session was ended for security reasons. Please sign in again.",
            code="refresh_reuse_detected",
        )

    record = load_active_refresh(session, jti, _raw_bearer_token())
    user = load_user(session, record.user_id)

    tokens = issue_tokens(session, user)
    record.revoked_at = utcnow()
    record.replaced_by_jti = str(decode_token(tokens["refresh_token"])["rjti"])

    audit.record(
        session,
        action="auth.refresh",
        actor_user_id=user.id,
        actor_username=user.username,
        actor_role=user.role.code,
        entity_type="refresh_token",
        entity_id=record.replaced_by_jti,
        detail={"rotated_from": jti},
    )

    response = jsonify({"user": _user_payload(user), "permissions": _permissions(user.role.code)})
    set_access_cookies(response, tokens["access_token"])
    set_refresh_cookies(response, tokens["refresh_token"])
    return response, 200


@bp.post("/logout")
@jwt_required(refresh=True)
def logout():
    session = db_session()
    claims = get_jwt()
    jti = str(claims.get("rjti") or "")
    user_id = int(get_jwt_identity())

    if jti:
        revoke_refresh_token(session, jti)

    audit.record(
        session,
        action="auth.logout",
        actor_user_id=user_id,
        actor_username=claims.get("username"),
        actor_role=claims.get("role"),
        entity_type="refresh_token",
        entity_id=jti or None,
        detail={"scope": "current_session"},
    )

    response = jsonify({"logged_out": True})
    unset_jwt_cookies(response)
    return response, 200


# -- identity --------------------------------------------------------------


@bp.get("/me")
@authenticated
def me():
    user = current_user()
    return (
        jsonify(
            {
                "user": _user_payload(user),
                # Cosmetic navigation hints only; see _PERMISSION_ROLES.
                "permissions": _permissions(user.role.code),
                "signing_key": _signing_key_state(user),
            }
        ),
        200,
    )


# -- step-up re-authentication --------------------------------------------


def _validate_step_up_action(action: str) -> str:
    if not _ACTION_PATTERN.match(action) or len(action) > 60:
        raise ValidationError(
            "action must be a dotted lower-case identifier.", code="invalid_action"
        )
    # Batch actions are pinned to the state machine; anything else (revealing a
    # bank account, for example) is named by the endpoint that will consume the
    # nonce, and consume_step_up refuses a nonce minted for a different action.
    if action.startswith("batch.") and action not in _BATCH_STEP_UP_ACTIONS:
        raise ValidationError(
            "That workflow step does not use step-up re-authentication.",
            code="invalid_action",
            details={"step_up_actions": sorted(_BATCH_STEP_UP_ACTIONS)},
        )
    return action


@bp.post("/step-up")
@limiter.limit(_login_rate_limit)
@authenticated
def step_up():
    body = _body()
    password = _secret(body, "password")
    action = _validate_step_up_action(_text(body, "action", max_length=60))

    batch_id_raw = body.get("batch_id")
    batch_id: int | None = None
    if batch_id_raw is not None:
        if isinstance(batch_id_raw, bool) or not isinstance(batch_id_raw, int):
            raise ValidationError("batch_id must be an integer.", code="invalid_field")
        batch_id = batch_id_raw

    session = db_session()
    user = current_user()

    # Clients address batches by their human reference, not by a surrogate key,
    # so accept either. Resolving here keeps the numeric id out of every
    # response payload.
    batch_uid_raw = body.get("batch_uid")
    if batch_uid_raw is not None:
        if not isinstance(batch_uid_raw, str) or not batch_uid_raw.strip():
            raise ValidationError("batch_uid must be a string.", code="invalid_field")
        resolved = session.execute(
            select(PayrollBatch).where(PayrollBatch.batch_uid == batch_uid_raw.strip())
        ).scalar_one_or_none()
        if resolved is None:
            raise NotFoundError(
                "That payroll batch does not exist.", code="batch_not_found"
            )
        if batch_id is not None and batch_id != resolved.id:
            raise ValidationError(
                "batch_id and batch_uid refer to different batches.",
                code="invalid_field",
            )
        batch_id = resolved.id

    if not verify_password(user.password_hash, password):
        audit.record(
            session,
            action="auth.step_up",
            outcome="denied",
            entity_type="step_up",
            entity_id=action,
            # No batch_id column here: it has not been validated yet, and
            # audit_log.batch_id is a foreign key.
            detail={"reason": "wrong_password", "requested_action": action},
        )
        session.commit()
        raise UnauthorizedError(
            "Your password could not be verified.", code="invalid_credentials"
        )

    if batch_id is not None and session.get(PayrollBatch, batch_id) is None:
        raise NotFoundError("That payroll batch does not exist.", code="batch_not_found")

    record = create_step_up(session, user, action, batch_id)
    audit.record(
        session,
        action="auth.step_up",
        entity_type="step_up",
        entity_id=record.id,
        batch_id=batch_id,
        detail={"requested_action": action},
    )

    return (
        jsonify(
            {
                "nonce": record.nonce,
                "expires_at": _iso(record.expires_at),
                "action": record.action,
            }
        ),
        200,
    )


# -- signing keys ----------------------------------------------------------


@bp.get("/signing-key")
@authenticated
def get_signing_key():
    """Returns the caller's own wrapped key material for browser unwrapping.

    There is no user selector on this route by design: the only key a caller
    can reach is the one hanging off their own authenticated identity. The
    private half is AES-256-GCM sealed under a passphrase this server has never
    seen, so what leaves here is unusable without the signer.
    """
    session = db_session()
    user = current_user()

    if not (user.signing_key_wrapped and user.signing_key_salt and user.signing_public_key):
        raise NotFoundError(
            "You do not have a signing key yet. Create one before signing.",
            code="signing_key_absent",
        )

    audit.record(
        session,
        action="auth.signing_key_fetched",
        entity_type="app_user",
        entity_id=user.id,
        detail={"fingerprint": signing.public_key_fingerprint(user.signing_public_key)},
    )

    return (
        jsonify(
            {
                "wrapped_b64": signing.b64(user.signing_key_wrapped),
                "salt_b64": signing.b64(user.signing_key_salt),
                "iterations": user.signing_key_iterations or signing.KDF_ITERATIONS,
                "algorithm": user.signing_algorithm or signing.SIGNATURE_ALGORITHM,
                "public_key_b64": signing.b64(user.signing_public_key),
                "fingerprint": signing.public_key_fingerprint(user.signing_public_key),
            }
        ),
        200,
    )


@bp.post("/signing-key")
@limiter.limit(_login_rate_limit)
@authenticated
def create_signing_key():
    body = _body()
    current_password = _secret(body, "current_password")
    passphrase = _secret(body, "signing_passphrase")

    session = db_session()
    user = current_user()

    if not verify_password(user.password_hash, current_password):
        audit.record(
            session,
            action="auth.signing_key_denied",
            outcome="denied",
            entity_type="app_user",
            entity_id=user.id,
            detail={"reason": "wrong_password"},
        )
        session.commit()
        raise UnauthorizedError(
            "Your password could not be verified.", code="invalid_credentials"
        )

    validate_password_strength(passphrase)
    if passphrase == current_password:
        raise ValidationError(
            "The signing passphrase must differ from your login password.",
            code="passphrase_reuses_password",
        )

    rotating = bool(user.signing_public_key and user.signing_key_wrapped)
    previous_fingerprint = (
        signing.public_key_fingerprint(user.signing_public_key) if rotating else None
    )

    private_der, _public_der = signing.generate_signing_key()
    bundle = signing.wrap_signing_key(private_der, passphrase)
    del private_der  # nothing downstream may touch the unwrapped key

    for column, value in bundle.as_record().items():
        setattr(user, column, value)

    fingerprint = signing.public_key_fingerprint(bundle.public_key_spki)

    # Tell the decryption boundary whose key this is. Without it that service
    # can only check an evidence bundle is self-consistent, not that the key
    # signing it belongs to the named HR Checker -- so registration happens
    # here, on an action that already required the user's password.
    #
    # A failure is fatal to the request on purpose: silently keeping a key the
    # decryption service will later refuse would turn a clear error now into a
    # confusing "unknown_signer" at payment time.
    registration: dict[str, object]
    try:
        registration = clients.decryption_service().register_signer(
            signer_user_id=user.id,
            username=user.username,
            role_code=user.role.code,
            public_key_b64=signing.b64(bundle.public_key_spki),
            note="rotation" if rotating else "initial registration",
        )
    except AwanaError as exc:
        raise UpstreamError(
            "Your approval key could not be registered with the Finance "
            "Decryption Service, so it was not saved. Try again once that "
            "service is reachable.",
            code="signer_registration_failed",
        ) from exc

    audit.record(
        session,
        action="auth.signing_key_rotated" if rotating else "auth.signing_key_created",
        entity_type="app_user",
        entity_id=user.id,
        detail={
            "fingerprint": fingerprint,
            "previous_fingerprint": previous_fingerprint,
            "algorithm": signing.SIGNATURE_ALGORITHM,
            "kdf": signing.KDF_NAME,
            "kdf_iterations": bundle.kdf_iterations,
            "registered_with_decryption_service": bool(
                registration.get("registered")
            ),
        },
    )

    return (
        jsonify(
            {
                # Signatures already recorded keep their own copy of the public
                # key, so a rotation never invalidates a signed batch.
                "rotated": rotating,
                "fingerprint": fingerprint,
                "algorithm": signing.SIGNATURE_ALGORITHM,
                "public_key_b64": signing.b64(bundle.public_key_spki),
            }
        ),
        201,
    )


# -- password ---------------------------------------------------------------


@bp.post("/change-password")
@limiter.limit(_login_rate_limit)
@authenticated
def change_password():
    body = _body()
    current_password = _secret(body, "current_password")
    new_password = _secret(body, "new_password")

    session = db_session()
    user = current_user()

    if not verify_password(user.password_hash, current_password):
        audit.record(
            session,
            action="auth.password_change",
            outcome="denied",
            entity_type="app_user",
            entity_id=user.id,
            detail={"reason": "wrong_password"},
        )
        session.commit()
        raise UnauthorizedError(
            "Your current password could not be verified.", code="invalid_credentials"
        )

    validate_password_strength(new_password)
    if new_password == current_password:
        raise ValidationError(
            "The new password must differ from the current one.",
            code="password_unchanged",
        )

    user.password_hash = hash_password(new_password)
    user.password_changed_at = utcnow()
    user.failed_login_count = 0
    user.locked_until = None
    revoked = revoke_all_for_user(session, user.id)

    audit.record(
        session,
        action="auth.password_changed",
        entity_type="app_user",
        entity_id=user.id,
        detail={"sessions_revoked": revoked},
    )

    response = jsonify({"password_changed": True, "sessions_revoked": revoked})
    # Every refresh token is gone, so the surviving access cookie would only
    # buy a few confusing minutes. End the browser session here.
    unset_jwt_cookies(response)
    return response, 200
