"""Authentication, endpoint-level authorisation and step-up re-authentication.

Authorisation is a server-side decision on every request. Hiding a navigation
item is a usability nicety and is never relied upon: each protected view
carries an explicit `@require_roles(...)` and every object-level rule (maker
must differ from checker, and so on) is re-checked in the service layer.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Callable, Iterable

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from flask import current_app, g, jsonify, request
from flask_jwt_extended import (
    create_access_token,
    create_refresh_token,
    get_jwt,
    get_jwt_identity,
    verify_jwt_in_request,
)
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app import audit
from app.extensions import db_session
from app.models import AppUser, RefreshToken, Role, RoleCode, StepUpAuthentication
from awana_common.errors import ForbiddenError, UnauthorizedError, ValidationError

_hasher = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=2)

PASSWORD_MIN_LENGTH = 12
_PASSWORD_RULES = (
    (re.compile(r"[a-z]"), "a lowercase letter"),
    (re.compile(r"[A-Z]"), "an uppercase letter"),
    (re.compile(r"[0-9]"), "a digit"),
    (re.compile(r"[^A-Za-z0-9]"), "a symbol"),
)


def utcnow() -> datetime:
    return datetime.now(tz=timezone.utc)


# -- passwords -------------------------------------------------------------


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def validate_password_strength(password: str) -> None:
    problems: list[str] = []
    if len(password) < PASSWORD_MIN_LENGTH:
        problems.append(f"at least {PASSWORD_MIN_LENGTH} characters")
    for pattern, description in _PASSWORD_RULES:
        if not pattern.search(password):
            problems.append(description)
    if problems:
        raise ValidationError(
            "Password must contain " + ", ".join(problems) + ".",
            code="weak_password",
        )


# -- tokens ----------------------------------------------------------------


def _token_fingerprint(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def issue_tokens(session: Session, user: AppUser) -> dict[str, str]:
    """Issues an access/refresh pair and records the refresh token server-side."""
    claims = {
        "role": user.role.code,
        "username": user.username,
        "full_name": user.full_name,
    }
    access_token = create_access_token(identity=str(user.id), additional_claims=claims)
    jti = secrets.token_hex(16)
    refresh_token = create_refresh_token(
        identity=str(user.id), additional_claims={**claims, "rjti": jti}
    )

    lifetime: timedelta = current_app.config["JWT_REFRESH_TOKEN_EXPIRES"]
    session.add(
        RefreshToken(
            user_id=user.id,
            jti=jti,
            token_hash=_token_fingerprint(refresh_token),
            expires_at=utcnow() + lifetime,
            user_agent=(request.headers.get("User-Agent") or "")[:255],
            ip_address=request.remote_addr,
        )
    )
    return {"access_token": access_token, "refresh_token": refresh_token}


def revoke_refresh_token(session: Session, jti: str) -> None:
    token = session.execute(
        select(RefreshToken).where(RefreshToken.jti == jti)
    ).scalar_one_or_none()
    if token is not None and token.revoked_at is None:
        token.revoked_at = utcnow()


def revoke_all_for_user(session: Session, user_id: int) -> int:
    tokens = (
        session.execute(
            select(RefreshToken).where(
                RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None)
            )
        )
        .scalars()
        .all()
    )
    for token in tokens:
        token.revoked_at = utcnow()
    return len(tokens)


def load_active_refresh(session: Session, jti: str, raw_token: str) -> RefreshToken:
    token = session.execute(
        select(RefreshToken).where(RefreshToken.jti == jti)
    ).scalar_one_or_none()
    if token is None or token.revoked_at is not None:
        raise UnauthorizedError("Session is no longer valid.", code="session_revoked")
    if token.token_hash != _token_fingerprint(raw_token):
        raise UnauthorizedError("Session is no longer valid.", code="session_revoked")
    if token.expires_at <= utcnow():
        raise UnauthorizedError("Session has expired.", code="session_expired")
    return token


# -- current identity ------------------------------------------------------


def load_user(session: Session, user_id: int | str) -> AppUser:
    user = session.execute(
        select(AppUser).options(joinedload(AppUser.role)).where(AppUser.id == int(user_id))
    ).scalar_one_or_none()
    if user is None:
        raise UnauthorizedError("Session is no longer valid.", code="unknown_subject")
    if not user.active:
        raise ForbiddenError("This account has been disabled.", code="account_disabled")
    return user


def current_user() -> AppUser:
    user = getattr(g, "current_user", None)
    if user is None:
        raise UnauthorizedError("Authentication is required.")
    return user


def authenticated(view: Callable) -> Callable:
    """Requires a valid, unexpired access token belonging to an enabled user."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        verify_jwt_in_request()
        session = db_session()
        user = load_user(session, get_jwt_identity())
        claimed_role = get_jwt().get("role")
        if claimed_role != user.role.code:
            # The role changed after the token was minted; force re-login rather
            # than trusting a stale claim.
            raise UnauthorizedError(
                "Your access level changed. Please sign in again.",
                code="role_changed",
            )
        g.current_user = user
        g.jwt_claims = get_jwt()
        return view(*args, **kwargs)

    return wrapper


def require_roles(*roles: RoleCode | str) -> Callable:
    """Endpoint-level RBAC. Always applied on the server, never in the client."""
    allowed = {role.value if isinstance(role, RoleCode) else str(role) for role in roles}

    def decorator(view: Callable) -> Callable:
        @wraps(view)
        @authenticated
        def wrapper(*args, **kwargs):
            user = current_user()
            if user.role.code not in allowed:
                session = db_session()
                audit.record(
                    session,
                    action="authorization.denied",
                    outcome="denied",
                    entity_type="endpoint",
                    entity_id=request.endpoint,
                    detail={
                        "required_roles": sorted(allowed),
                        "actual_role": user.role.code,
                        "method": request.method,
                        "path": request.path,
                    },
                )
                session.commit()
                raise ForbiddenError(
                    "Your role is not permitted to perform this action.",
                    code="role_not_permitted",
                    details={"required_roles": sorted(allowed)},
                )
            return view(*args, **kwargs)

        wrapper.__required_roles__ = allowed  # type: ignore[attr-defined]
        return wrapper

    return decorator


# -- step-up re-authentication --------------------------------------------


def create_step_up(
    session: Session, user: AppUser, action: str, batch_id: int | None = None
) -> StepUpAuthentication:
    ttl = int(current_app.config.get("STEP_UP_TTL_SECONDS", 300))
    record = StepUpAuthentication(
        user_id=user.id,
        batch_id=batch_id,
        action=action,
        nonce=secrets.token_urlsafe(32),
        expires_at=utcnow() + timedelta(seconds=ttl),
    )
    session.add(record)
    session.flush()
    return record


def consume_step_up(
    session: Session,
    *,
    nonce: str,
    user: AppUser,
    action: str,
    batch_id: int | None = None,
) -> StepUpAuthentication:
    """Single-use, time-boxed, bound to one user, action and batch."""
    if not nonce:
        raise ForbiddenError(
            "Re-authentication is required before this action.",
            code="step_up_required",
        )
    record = session.execute(
        select(StepUpAuthentication).where(StepUpAuthentication.nonce == nonce)
    ).scalar_one_or_none()

    if (
        record is None
        or record.user_id != user.id
        or record.action != action
        or (batch_id is not None and record.batch_id not in (None, batch_id))
    ):
        raise ForbiddenError(
            "Re-authentication is required before this action.",
            code="step_up_invalid",
        )
    if record.consumed_at is not None:
        raise ForbiddenError(
            "This re-authentication has already been used.", code="step_up_replayed"
        )
    if record.expires_at <= utcnow():
        raise ForbiddenError(
            "Re-authentication has expired. Please confirm your credentials again.",
            code="step_up_expired",
        )
    record.consumed_at = utcnow()
    return record


# -- role helpers ----------------------------------------------------------


def role_by_code(session: Session, code: RoleCode | str) -> Role:
    value = code.value if isinstance(code, RoleCode) else code
    role = session.execute(select(Role).where(Role.code == value)).scalar_one_or_none()
    if role is None:
        raise ValidationError(f"Unknown role {value!r}.", code="unknown_role")
    return role


def roles_payload(roles: Iterable[Role]) -> list[dict[str, str]]:
    return [
        {
            "code": role.code,
            "name": role.name,
            "description": role.description,
            "sees_plaintext": role.sees_plaintext,
        }
        for role in roles
    ]


def safe_auth_failure() -> tuple:
    """One response shape for every credential failure.

    Distinguishing "no such user" from "wrong password" is a username oracle,
    so both paths return this.
    """
    return (
        jsonify(
            {
                "error": {
                    "code": "invalid_credentials",
                    "message": "Username or password is incorrect.",
                }
            }
        ),
        401,
    )
