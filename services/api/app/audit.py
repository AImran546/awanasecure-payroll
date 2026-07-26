"""Append-only, hash-chained audit journal (NFR3, FR8).

Each entry commits to the previous entry's hash, so altering or removing a row
invalidates every hash that follows it. `verify_chain` recomputes the whole
chain and reports the first break. The migration additionally installs
PostgreSQL rules that reject UPDATE and DELETE on `audit_log`, so the guarantee
does not depend on the application behaving.
"""

from __future__ import annotations

import hashlib
from datetime import date, datetime
from decimal import Decimal
from typing import Any

from flask import g, has_request_context, request
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.models import AuditLog

GENESIS_HASH = "0" * 64

#: Arbitrary but stable key for the PostgreSQL advisory lock guarding appends.
AUDIT_LOCK_KEY = 0x4157414E41303031

#: Keys that must never appear in an audit detail payload. Salary figures
#: belong inside ciphertext, not in a journal that many roles can read.
FORBIDDEN_DETAIL_KEYS = frozenset(
    {
        "basic",
        "allowance",
        "bonus",
        "overtime_pay",
        "overtimepay",
        "claim_amount",
        "gross_pay",
        "grosspay",
        "net_pay",
        "netpay",
        "pcb",
        "epf",
        "socso",
        "eis",
        "zakat",
        "salary",
        "components",
        "password",
        "passphrase",
        "secret_key",
        "secretkey",
        "token",
    }
)


class AuditDetailLeak(ValueError):
    """Raised when an audit payload would record a salary or a credential."""


def _normalise(value: Any) -> Any:
    """Makes a detail payload safe for canonical hashing.

    Canonical JSON refuses floats on purpose: a signature must not depend on
    how a language formats a double. Audit details legitimately carry
    measurements such as ``total_ms``, so they are pinned to three decimal
    places here and stored as strings, which keeps the chain hash reproducible
    without loosening the rule that protects signatures.
    """
    if isinstance(value, float):
        return f"{value:.3f}"
    if isinstance(value, Decimal):
        return format(value, "f")
    if isinstance(value, dict):
        return {str(key): _normalise(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalise(item) for item in value]
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return value


def _assert_clean(detail: Any, path: str = "detail") -> None:
    if isinstance(detail, dict):
        for key, value in detail.items():
            if str(key).lower().replace("-", "_") in FORBIDDEN_DETAIL_KEYS:
                raise AuditDetailLeak(
                    f"{path}.{key} is not allowed in an audit record."
                )
            _assert_clean(value, f"{path}.{key}")
    elif isinstance(detail, (list, tuple)):
        for index, value in enumerate(detail):
            _assert_clean(value, f"{path}[{index}]")


def _entry_hash(
    *,
    prev_hash: str,
    seq: int,
    actor_user_id: int | None,
    actor_role: str | None,
    action: str,
    entity_type: str | None,
    entity_id: str | None,
    batch_id: int | None,
    outcome: str,
    detail: dict[str, Any],
) -> str:
    from awana_common.canonical import canonical_bytes

    payload = canonical_bytes(
        {
            "prev": prev_hash,
            "seq": seq,
            "actor_user_id": actor_user_id,
            "actor_role": actor_role,
            "action": action,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "batch_id": batch_id,
            "outcome": outcome,
            "detail": detail,
        }
    )
    return hashlib.sha256(b"awanasecure/audit/v1" + payload).hexdigest()


def record(
    session: Session,
    *,
    action: str,
    outcome: str = "success",
    actor_user_id: int | None = None,
    actor_username: str | None = None,
    actor_role: str | None = None,
    entity_type: str | None = None,
    entity_id: str | int | None = None,
    batch_id: int | None = None,
    detail: dict[str, Any] | None = None,
) -> AuditLog:
    """Appends one entry. The caller's transaction owns the commit."""
    detail = _normalise(detail or {})
    _assert_clean(detail)

    if actor_user_id is None and has_request_context():
        identity = getattr(g, "current_user", None)
        if identity is not None:
            actor_user_id = identity.id
            actor_username = actor_username or identity.username
            actor_role = actor_role or identity.role.code

    # Serialise chain appends: two concurrent requests must not read the same
    # tail and fork the chain. A transaction-scoped advisory lock is released
    # automatically on commit or rollback.
    if session.get_bind().dialect.name == "postgresql":
        session.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": AUDIT_LOCK_KEY})

    tail = session.execute(
        select(AuditLog.seq, AuditLog.entry_hash)
        .order_by(AuditLog.seq.desc())
        .limit(1)
    ).first()

    seq = (tail[0] if tail else 0) + 1
    prev_hash = tail[1] if tail else GENESIS_HASH

    entry_hash = _entry_hash(
        prev_hash=prev_hash,
        seq=seq,
        actor_user_id=actor_user_id,
        actor_role=actor_role,
        action=action,
        entity_type=entity_type,
        entity_id=str(entity_id) if entity_id is not None else None,
        batch_id=batch_id,
        outcome=outcome,
        detail=detail,
    )

    entry = AuditLog(
        seq=seq,
        batch_id=batch_id,
        actor_user_id=actor_user_id,
        actor_username=actor_username,
        actor_role=actor_role,
        action=action,
        entity_type=entity_type,
        entity_id=str(entity_id) if entity_id is not None else None,
        outcome=outcome,
        detail=detail,
        request_id=getattr(g, "request_id", None) if has_request_context() else None,
        ip_address=request.remote_addr if has_request_context() else None,
        user_agent=(
            (request.headers.get("User-Agent") or "")[:255]
            if has_request_context()
            else None
        ),
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    session.add(entry)
    session.flush()
    return entry


def verify_chain(session: Session, *, limit: int | None = None) -> dict[str, Any]:
    """Recomputes the chain. Returns the first break, if any."""
    query = select(AuditLog).order_by(AuditLog.seq.asc())
    if limit:
        query = query.limit(limit)

    prev_hash = GENESIS_HASH
    checked = 0
    expected_seq = 1
    for entry in session.execute(query).scalars():
        if entry.seq != expected_seq:
            return {
                "valid": False,
                "checked": checked,
                "broken_at_seq": entry.seq,
                "reason": f"sequence gap: expected {expected_seq}, found {entry.seq}",
            }
        if entry.prev_hash != prev_hash:
            return {
                "valid": False,
                "checked": checked,
                "broken_at_seq": entry.seq,
                "reason": "prev_hash does not match the preceding entry",
            }
        recomputed = _entry_hash(
            prev_hash=entry.prev_hash,
            seq=entry.seq,
            actor_user_id=entry.actor_user_id,
            actor_role=entry.actor_role,
            action=entry.action,
            entity_type=entry.entity_type,
            entity_id=entry.entity_id,
            batch_id=entry.batch_id,
            outcome=entry.outcome,
            detail=entry.detail or {},
        )
        if recomputed != entry.entry_hash:
            return {
                "valid": False,
                "checked": checked,
                "broken_at_seq": entry.seq,
                "reason": "entry_hash does not match the recorded content",
            }
        prev_hash = entry.entry_hash
        checked += 1
        expected_seq += 1

    total = session.execute(select(func.count()).select_from(AuditLog)).scalar_one()
    return {
        "valid": True,
        "checked": checked,
        "total": total,
        "head_hash": prev_hash,
    }
