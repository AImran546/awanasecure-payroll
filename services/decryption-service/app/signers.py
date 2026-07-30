"""Attributing an approval signature to a person, not just to a key.

The decryption service verifies the HR Checker's signature against a public key
that arrives in the same request. That proves the bundle is internally
consistent and was not altered in transit, and nothing more: a caller who signs
with a key of their own satisfies it perfectly.

This module closes that gap. The application API registers each signer's public
key when the signer creates or rotates it -- an action that requires
authenticating as that user and supplying their password -- and `attribute`
refuses any key this service cannot tie to the named signer.

Residual risk, stated plainly rather than designed away: a fully compromised
API could register a rogue key here. What this removes is the weaker and much
more likely attack, where someone reaches this service directly with a stolen
service token but cannot authenticate as a user. See docs/limitations.md.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import BankAuthorisedSigner

ACTIVE = "active"
REVOKED = "revoked"


def utcnow() -> datetime:
    return datetime.now(tz=timezone.utc)


def fingerprint(public_key_spki: bytes) -> str:
    """SHA-256 of the SPKI bytes. Stable across encodings of the same key."""
    return hashlib.sha256(public_key_spki).hexdigest()


@dataclass(frozen=True)
class Attribution:
    trusted: bool
    code: str = "signer_trusted"
    message: str = ""
    username: str | None = None
    role_code: str | None = None


def attribute(
    session: Session, *, signer_user_id: int, public_key_spki: bytes
) -> Attribution:
    """Whether this key is the one registered for this signer."""
    row = session.execute(
        select(BankAuthorisedSigner).where(
            BankAuthorisedSigner.signer_user_id == int(signer_user_id),
            BankAuthorisedSigner.status == ACTIVE,
        )
    ).scalar_one_or_none()

    if row is None:
        return Attribution(
            trusted=False,
            code="unknown_signer",
            message=(
                "No approval key is registered for this signer. A batch cannot be "
                "decrypted on the strength of a key this service has never seen."
            ),
        )

    # compare_digest on the raw key, not the fingerprint: comparing the thing
    # itself removes any argument about hash collisions, and both are short.
    if not hmac.compare_digest(bytes(row.public_key_spki), bytes(public_key_spki)):
        return Attribution(
            trusted=False,
            code="signer_key_mismatch",
            message=(
                "The signature verifies, but against a key that is not the one "
                "registered for this signer."
            ),
            username=row.username,
            role_code=row.role_code,
        )

    return Attribution(
        trusted=True, username=row.username, role_code=row.role_code
    )


def register(
    session: Session,
    *,
    signer_user_id: int,
    username: str,
    role_code: str,
    public_key_spki: bytes,
    note: str | None = None,
) -> tuple[BankAuthorisedSigner, bool]:
    """Records a signer's approval key. Returns ``(row, rotated)``.

    Re-registering the identical key is a no-op, so the API can call this
    freely -- on login, on startup backfill, or after a rotation -- without
    churning the table. A *different* key revokes the previous one rather than
    replacing it, because a batch signed under the old key must stay
    attributable for the retention period.
    """
    existing = session.execute(
        select(BankAuthorisedSigner).where(
            BankAuthorisedSigner.signer_user_id == int(signer_user_id),
            BankAuthorisedSigner.status == ACTIVE,
        )
    ).scalar_one_or_none()

    if existing is not None:
        if hmac.compare_digest(
            bytes(existing.public_key_spki), bytes(public_key_spki)
        ):
            existing.username = username
            existing.role_code = role_code
            return existing, False
        existing.status = REVOKED
        existing.revoked_at = utcnow()
        session.flush()

    row = BankAuthorisedSigner(
        signer_user_id=int(signer_user_id),
        username=username,
        role_code=role_code,
        public_key_spki=public_key_spki,
        key_fingerprint=fingerprint(public_key_spki),
        status=ACTIVE,
        note=note,
    )
    session.add(row)
    session.flush()
    return row, existing is not None


def revoke(session: Session, *, signer_user_id: int) -> int:
    """Revokes whatever key is active for a signer. Returns rows affected."""
    rows = (
        session.execute(
            select(BankAuthorisedSigner).where(
                BankAuthorisedSigner.signer_user_id == int(signer_user_id),
                BankAuthorisedSigner.status == ACTIVE,
            )
        )
        .scalars()
        .all()
    )
    for row in rows:
        row.status = REVOKED
        row.revoked_at = utcnow()
    return len(rows)


def summary(row: BankAuthorisedSigner) -> dict[str, object]:
    """Metadata only -- the public key itself is not echoed back."""
    return {
        "signer_user_id": row.signer_user_id,
        "username": row.username,
        "role_code": row.role_code,
        "key_fingerprint": row.key_fingerprint,
        "status": row.status,
        "registered_at": row.registered_at.isoformat() if row.registered_at else None,
        "revoked_at": row.revoked_at.isoformat() if row.revoked_at else None,
    }
