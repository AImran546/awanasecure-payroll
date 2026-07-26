"""Key-version metadata synchronisation.

The application database records *metadata* about CKKS key versions so that a
batch can be pinned to the key it was encrypted under (report section 4.4.1).
The key material itself lives in the Finance Decryption Service; this module is
the only place that talks to it about keys, and it deliberately copies nothing
but fingerprints and identifiers.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit, clients
from app.models import KeyStatus, KeyVersion
from awana_common.errors import ValidationError

#: Any field whose name looks like secret key material is a bug upstream, and
#: must never be copied into the application database.
_FORBIDDEN = ("secret", "private", "sk_", "seckey")


def assert_no_secret_material(payload: dict[str, Any]) -> None:
    for key in payload:
        lowered = str(key).lower()
        if any(marker in lowered for marker in _FORBIDDEN):
            raise ValidationError(
                "The decryption service returned a field that looks like secret key "
                "material. Refusing to continue.",
                code="secret_key_leak_suspected",
            )


def sync_active_key_version(session: Session) -> KeyVersion:
    """Fetches the active key from the decryption service and records it.

    Idempotent: an already-known key version is returned as-is. A newly seen
    version is inserted as active and any previously active version is retired,
    which is what makes rotation visible to the application without the
    application ever handling key material.
    """
    payload = clients.decryption_service().active_key()
    assert_no_secret_material(payload)

    uid = payload.get("key_version_uid")
    if not uid:
        raise ValidationError(
            "The decryption service did not report a key version.",
            code="key_version_missing",
        )

    existing = session.execute(
        select(KeyVersion).where(KeyVersion.key_version_uid == uid)
    ).scalar_one_or_none()
    if existing is not None:
        if existing.status != KeyStatus.ACTIVE.value:
            existing.status = KeyStatus.ACTIVE.value
            existing.retired_at = None
        return existing

    now = datetime.now(tz=timezone.utc)
    for previous in (
        session.execute(
            select(KeyVersion).where(KeyVersion.status == KeyStatus.ACTIVE.value)
        )
        .scalars()
        .all()
    ):
        previous.status = KeyStatus.RETIRED.value
        previous.retired_at = now

    record = KeyVersion(
        key_version_uid=uid,
        public_key_fingerprint=payload["public_key_fingerprint"],
        context_fingerprint=payload["context_fingerprint"],
        evaluation_key_ref=payload.get(
            "evaluation_key_ref", f"decryption-service:{uid}"
        ),
        params_sha256=payload["params_sha256"],
        packing_version=payload["packing_version"],
        status=KeyStatus.ACTIVE.value,
        notes=payload.get("notes"),
    )
    session.add(record)
    session.flush()

    audit.record(
        session,
        action="key.version_registered",
        entity_type="key_version",
        entity_id=uid,
        detail={
            "key_version_uid": uid,
            "context_fingerprint": record.context_fingerprint,
            "public_key_fingerprint": record.public_key_fingerprint,
            "packing_version": record.packing_version,
        },
    )
    return record


def active_key_version(session: Session, *, refresh: bool = False) -> KeyVersion:
    if not refresh:
        record = session.execute(
            select(KeyVersion).where(KeyVersion.status == KeyStatus.ACTIVE.value)
        ).scalar_one_or_none()
        if record is not None:
            return record
    return sync_active_key_version(session)


def key_version_by_uid(session: Session, uid: str) -> KeyVersion:
    record = session.execute(
        select(KeyVersion).where(KeyVersion.key_version_uid == uid)
    ).scalar_one_or_none()
    if record is None:
        raise ValidationError(
            "Unknown CKKS key version.", code="unknown_key_version"
        )
    return record
