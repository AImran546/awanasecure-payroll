"""Custody of the CKKS key material (build contract invariant 2, FR10).

The guarantee this module makes is not "we promise not to send the secret key";
it is that **there is no code path that serialises it outward**. Concretely:

  * the only function that unseals it is ``_unseal_secret_key``, it is module
    private, and its single caller is ``secret_session`` below;
  * ``secret_session`` hands the base64 straight to a SEAL worker it spawned
    itself and kills that worker in a ``finally``, so the plaintext key is
    resident for one authorised decryption rather than for the process
    lifetime;
  * every dict this module returns to a caller passes through
    ``assert_no_secret_material``, which refuses any key matching
    /secret|private/i at any depth.

A constant asserting good intentions would not be worth much on its own, which
is why the one below is a signpost to the three mechanisms above rather than
the mechanism itself.
"""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator, Mapping

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import KEK_VARIABLE
from app.models import BankKeyEvent, BankKeyVersion, KeyStatus
from awana_common.envelope import EnvelopeCipher
from awana_common.errors import ConflictError, NotFoundError
from awana_common.sealbridge import SealBridge
from awana_common.slots import CKKS_PARAMS, PACKING_VERSION

#: Enforced by ``assert_no_secret_material`` and by the absence of any public
#: function that returns unsealed key bytes. See the module docstring.
SECRET_KEY_NEVER_LEAVES = True

_FORBIDDEN_KEY = re.compile(r"secret|private", re.IGNORECASE)


class SecretMaterialLeak(RuntimeError):
    """Raised when an outbound payload would carry secret key material."""


def assert_no_secret_material(payload: Any, *, path: str = "$") -> Any:
    """Returns ``payload`` unchanged, or raises if any key looks secret.

    Called on the way out of every material builder. It is a cheap structural
    check rather than a value check on purpose: a reviewer can confirm it by
    reading the key names in one screen, and a future edit that adds
    ``secret_key_b64`` to a response fails immediately instead of shipping.
    """
    if isinstance(payload, Mapping):
        for key, value in payload.items():
            if _FORBIDDEN_KEY.search(str(key)):
                raise SecretMaterialLeak(
                    f"{path}.{key} would expose secret key material."
                )
            assert_no_secret_material(value, path=f"{path}.{key}")
    elif isinstance(payload, (list, tuple)):
        for index, value in enumerate(payload):
            assert_no_secret_material(value, path=f"{path}[{index}]")
    return payload


def utcnow() -> datetime:
    return datetime.now(tz=timezone.utc)


def new_key_version_uid() -> str:
    return f"kv-{utcnow():%Y%m%d}-{secrets.token_hex(4)}"


def secret_context(key_version_uid: str) -> str:
    """AAD binding the sealed key to its own version.

    A sealed blob copied onto a different row fails authentication, so a
    database edit cannot silently re-point a batch at another key.
    """
    return f"ckks-secret/{key_version_uid}"


def _new_bridge(*, timeout_seconds: float = 600.0) -> SealBridge:
    """A SEAL worker permitted to generate keys and to hold the secret key.

    Separate function so tests can substitute a stub, and so that every
    privileged worker in this service is created in exactly one place.
    """
    return SealBridge(
        allow_keygen=True, allow_secret_key=True, timeout_seconds=timeout_seconds
    )


def _unseal_secret_key(version: BankKeyVersion) -> str:
    """Base64 CKKS secret key. Module private; see the module docstring."""
    cipher = EnvelopeCipher.from_env(KEK_VARIABLE)
    raw = cipher.open(version.secret_key_sealed, context=version.kek_context)
    return base64.b64encode(raw).decode("ascii")


# -- lifecycle -------------------------------------------------------------


def record_key_event(
    session: Session,
    *,
    version: BankKeyVersion | None,
    key_version_uid: str,
    event: str,
    actor: str,
    reason: str | None = None,
    detail: dict[str, Any] | None = None,
) -> BankKeyEvent:
    row = BankKeyEvent(
        key_version_id=version.id if version is not None else None,
        key_version_uid=key_version_uid,
        event=event,
        actor=actor[:80],
        reason=reason,
        detail=assert_no_secret_material(detail or {}),
    )
    session.add(row)
    session.flush()
    return row


def generate_key_version(
    session: Session,
    *,
    actor: str,
    reason: str,
    notes: str | None = None,
    activate: bool = True,
) -> BankKeyVersion:
    """Generates a CKKS context and key set and seals the secret key.

    The plaintext secret key exists in this function's frame and inside the
    SEAL worker, nowhere else. Python cannot scrub the string from the heap, so
    the mitigation that actually holds is that the worker is killed here and
    the value is never handed to a caller.
    """
    if activate and active_version(session) is not None:
        raise ConflictError(
            "An active key version already exists; rotate instead of generating.",
            code="active_key_exists",
        )

    bridge = _new_bridge()
    try:
        generated = bridge.keygen()
    finally:
        bridge.close()

    descriptor: dict[str, Any] = generated["descriptor"]
    material: dict[str, Any] = generated["material"]

    if descriptor.get("packingVersion") != PACKING_VERSION:
        raise ConflictError(
            "The SEAL worker produced an unexpected packing version.",
            code="packing_version_mismatch",
        )

    key_version_uid = new_key_version_uid()
    context = secret_context(key_version_uid)
    sealed = EnvelopeCipher.from_env(KEK_VARIABLE).seal(
        base64.b64decode(material["secretKeyB64"], validate=True), context=context
    )

    params_blob = base64.b64decode(material["paramsB64"], validate=True)
    version = BankKeyVersion(
        key_version_uid=key_version_uid,
        status=KeyStatus.ACTIVE.value if activate else KeyStatus.RETIRED.value,
        packing_version=PACKING_VERSION,
        poly_modulus_degree=int(
            descriptor.get("polyModulusDegree", CKKS_PARAMS["polyModulusDegree"])
        ),
        scale_bits=int(descriptor.get("scaleBits", CKKS_PARAMS["scaleBits"])),
        coeff_modulus_bits=list(
            descriptor.get("coeffModulusBits", CKKS_PARAMS["coeffModulusBits"])
        ),
        slot_count=int(descriptor.get("slotCount", 0)),
        params_sha256=hashlib.sha256(params_blob).hexdigest(),
        context_fingerprint=str(descriptor.get("contextFingerprint", "")),
        public_key_fingerprint=str(descriptor.get("publicKeyFingerprint", "")),
        params_blob=params_blob,
        public_key_blob=base64.b64decode(material["publicKeyB64"], validate=True),
        relin_keys_blob=(
            base64.b64decode(material["relinKeysB64"], validate=True)
            if material.get("relinKeysB64")
            else None
        ),
        galois_keys_blob=(
            base64.b64decode(material["galoisKeysB64"], validate=True)
            if material.get("galoisKeysB64")
            else None
        ),
        secret_key_sealed=sealed,
        sealed_sha256=hashlib.sha256(sealed).hexdigest(),
        kek_context=context,
        created_by=actor[:80],
        notes=notes,
    )
    session.add(version)
    session.flush()

    record_key_event(
        session,
        version=version,
        key_version_uid=key_version_uid,
        event="generated",
        actor=actor,
        reason=reason,
        detail={
            "packing_version": PACKING_VERSION,
            "poly_modulus_degree": version.poly_modulus_degree,
            "scale_bits": version.scale_bits,
            "context_fingerprint": version.context_fingerprint,
            "public_key_fingerprint": version.public_key_fingerprint,
            "activated": activate,
        },
    )
    return version


def active_version(session: Session) -> BankKeyVersion | None:
    return session.execute(
        select(BankKeyVersion)
        .where(BankKeyVersion.status == KeyStatus.ACTIVE.value)
        .order_by(BankKeyVersion.id.desc())
    ).scalar_one_or_none()


def require_active_version(session: Session) -> BankKeyVersion:
    version = active_version(session)
    if version is None:
        raise NotFoundError(
            "No active CKKS key version exists. Generate one before use.",
            code="no_active_key_version",
        )
    return version


def version_by_uid(session: Session, key_version_uid: str) -> BankKeyVersion | None:
    """Any status, deliberately.

    A retired version must stay loadable: batches encrypted under it are still
    decryptable after a rotation (report section 4.4.1). Only ``revoked``
    denies use, and that is a decision the caller makes explicitly.
    """
    return session.execute(
        select(BankKeyVersion).where(
            BankKeyVersion.key_version_uid == key_version_uid
        )
    ).scalar_one_or_none()


def all_versions(session: Session) -> list[BankKeyVersion]:
    return list(
        session.execute(
            select(BankKeyVersion).order_by(BankKeyVersion.id.desc())
        ).scalars()
    )


def rotate(
    session: Session, *, actor: str, reason: str
) -> tuple[BankKeyVersion | None, BankKeyVersion]:
    """Retires the current active version and activates a fresh one.

    The retired row is never deleted. Its sealed secret key stays exactly where
    it was, because every batch already signed under it must remain
    decryptable for as long as the company keeps payroll records.
    """
    previous = active_version(session)
    if previous is not None:
        previous.status = KeyStatus.RETIRED.value
        previous.retired_at = utcnow()
        session.flush()
        record_key_event(
            session,
            version=previous,
            key_version_uid=previous.key_version_uid,
            event="retired",
            actor=actor,
            reason=reason,
            detail={"retained_for_historical_decryption": True},
        )

    current = generate_key_version(
        session, actor=actor, reason=reason, activate=True
    )
    record_key_event(
        session,
        version=current,
        key_version_uid=current.key_version_uid,
        event="activated",
        actor=actor,
        reason=reason,
        detail={
            "previous_key_version_uid": (
                previous.key_version_uid if previous is not None else None
            )
        },
    )
    return previous, current


# -- publishable material --------------------------------------------------


def _b64(blob: bytes | None) -> str | None:
    return base64.b64encode(blob).decode("ascii") if blob else None


def public_material(version: BankKeyVersion) -> dict[str, Any]:
    """Params plus the public key: what the HR browser needs to encrypt."""
    payload = {
        "key_version_uid": version.key_version_uid,
        "status": version.status,
        "packing_version": version.packing_version,
        "params_b64": _b64(version.params_blob),
        "public_key_b64": _b64(version.public_key_blob),
        "params_sha256": version.params_sha256,
        "context_fingerprint": version.context_fingerprint,
        "public_key_fingerprint": version.public_key_fingerprint,
        "params": {
            "scheme": CKKS_PARAMS["scheme"],
            "poly_modulus_degree": version.poly_modulus_degree,
            "coeff_modulus_bits": list(version.coeff_modulus_bits or []),
            "scale_bits": version.scale_bits,
            "security_level": CKKS_PARAMS["securityLevel"],
            "slot_count": version.slot_count,
        },
        "created_at": version.created_at.isoformat() if version.created_at else None,
        "retired_at": version.retired_at.isoformat() if version.retired_at else None,
    }
    return assert_no_secret_material(payload)


def evaluation_material(version: BankKeyVersion) -> dict[str, Any]:
    """Public material plus relinearisation and Galois keys for the HE engine.

    Evaluation keys let a holder compute on ciphertext. They do not let it
    decrypt, which is the whole point of handing them to a tier that must never
    see a salary.
    """
    payload = dict(public_material(version))
    payload["relin_keys_b64"] = _b64(version.relin_keys_blob)
    payload["galois_keys_b64"] = _b64(version.galois_keys_blob)
    payload["evaluation_key_ref"] = f"{version.key_version_uid}:relin+galois"
    return assert_no_secret_material(payload)


def version_summary(version: BankKeyVersion) -> dict[str, Any]:
    """Metadata only -- no key bytes at all, for listings and health checks."""
    payload = {
        "key_version_uid": version.key_version_uid,
        "status": version.status,
        "packing_version": version.packing_version,
        "context_fingerprint": version.context_fingerprint,
        "public_key_fingerprint": version.public_key_fingerprint,
        "params_sha256": version.params_sha256,
        "created_at": version.created_at.isoformat() if version.created_at else None,
        "retired_at": version.retired_at.isoformat() if version.retired_at else None,
    }
    return assert_no_secret_material(payload)


# -- authorised decryption -------------------------------------------------


@contextmanager
def secret_session(
    version: BankKeyVersion, *, timeout_seconds: float = 600.0
) -> Iterator[SealBridge]:
    """Yields a SEAL worker that can decrypt under ``version``, then kills it.

    Spawning per authorised decryption rather than caching one worker costs a
    few seconds of SEAL start-up on a job that runs once a month, and buys a
    process in which the key is absent for all the time in between.
    """
    bridge = _new_bridge(timeout_seconds=timeout_seconds)
    try:
        bridge.load(
            paramsB64=_b64(version.params_blob),
            publicKeyB64=_b64(version.public_key_blob),
            relinKeysB64=_b64(version.relin_keys_blob),
            galoisKeysB64=_b64(version.galois_keys_blob),
            secretKeyB64=_unseal_secret_key(version),
        )
        yield bridge
    finally:
        bridge.close()
