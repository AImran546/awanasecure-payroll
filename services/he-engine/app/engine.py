"""FR7: net pay computed on ciphertext, by a process that cannot decrypt.

Key material is pulled from the Finance Decryption Service at
``/v1/keys/evaluation`` on first use and cached by ``key_version_uid``. That
endpoint publishes parameters, the public key and the evaluation (relinearisation
and Galois) keys, and by contract never a secret key -- so this module verifies
that promise rather than trusting it. If a field whose name looks like secret or
private key material ever appears in the response, the engine latches into a
refusing state and logs a security event; it will not evaluate again until the
process is restarted against a corrected key service.

Nothing in this module writes a salary figure anywhere, because it never holds
one: every value it touches is CKKS ciphertext.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import logging
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping, NoReturn, Sequence

import requests
from flask import g, has_request_context

from awana_common.errors import AwanaError, UpstreamError, ValidationError
from awana_common.slots import CKKS_PARAMS, PACKING_VERSION

from app.backends import (
    BackendLine,
    CiphertextRejected,
    EvaluationFailed,
    HeBackend,
    KeyMaterial,
)

#: The one endpoint this tier is allowed to read from the decryption service.
KEY_ENDPOINT = "/v1/keys/evaluation"

#: Any field name matching this in published key material is a custody breach.
_SECRET_FIELD = re.compile(r"secret|private", re.IGNORECASE)

_MAX_LINE_REF = 64


class KeyVersionMismatch(AwanaError):
    """The batch was encrypted under a key version this engine has not loaded."""

    status_code = 409
    code = "key_version_mismatch"


class KeyMaterialRefused(AwanaError):
    """Published key material failed the custody check."""

    status_code = 500
    code = "key_material_refused"


def utcnow() -> datetime:
    return datetime.now(tz=timezone.utc)


def _request_id() -> str | None:
    return getattr(g, "request_id", None) if has_request_context() else None


@dataclass
class LoadedContext:
    key_version_uid: str
    packing_version: str
    material: KeyMaterial
    descriptor: dict[str, Any]
    loaded_at: datetime = field(default_factory=utcnow)


def secret_field_paths(node: Any, path: str = "$") -> list[str]:
    """Every field path in ``node`` whose name looks like secret key material."""
    found: list[str] = []
    if isinstance(node, Mapping):
        for key, value in node.items():
            child = f"{path}.{key}"
            if _SECRET_FIELD.search(str(key)):
                found.append(child)
            found.extend(secret_field_paths(value, child))
    elif isinstance(node, (list, tuple)):
        for index, value in enumerate(node):
            found.extend(secret_field_paths(value, f"{path}[{index}]"))
    return found


class HeEngine:
    """Holds one evaluation context at a time and runs the FR7 circuit on it."""

    def __init__(
        self,
        backend: HeBackend,
        *,
        decryption_service_url: str,
        service_token: str,
        key_fetch_timeout_seconds: int = 120,
        key_refresh_cooldown_seconds: int = 30,
        max_batch_lines: int = 500,
        max_ciphertext_bytes: int = 8 * 1024 * 1024,
        logger: logging.Logger | None = None,
    ) -> None:
        self.backend = backend
        self.decryption_service_url = decryption_service_url.rstrip("/")
        self.max_batch_lines = max_batch_lines
        self.max_ciphertext_bytes = max_ciphertext_bytes

        self._service_token = service_token
        self._key_fetch_timeout = key_fetch_timeout_seconds
        self._refresh_cooldown = key_refresh_cooldown_seconds
        self._logger = logger or logging.getLogger("he.engine")

        self._lock = threading.RLock()
        self._contexts: dict[str, LoadedContext] = {}
        self._active_uid: str | None = None
        self._last_fetch_at: float | None = None
        self._refusal: str | None = None

    # -- state ------------------------------------------------------------

    @property
    def refusal(self) -> str | None:
        """Set once the engine has decided it must not serve. Never cleared."""
        return self._refusal

    @property
    def loaded_key_version_uid(self) -> str | None:
        return self._active_uid

    def health(self) -> dict[str, Any]:
        return {
            "status": "refusing" if self._refusal else "ok",
            "engine": self.backend.name,
            "packing_version": PACKING_VERSION,
            "context_loaded": self._active_uid is not None,
            "key_version_uid": self._active_uid,
            "can_decrypt": False,
            "refusal": self._refusal,
        }

    def context(self) -> dict[str, Any]:
        """Descriptor, fingerprints and capabilities. Never key bytes."""
        loaded = self._ensure(None)
        descriptor = dict(loaded.descriptor)
        capabilities = dict(descriptor.pop("capabilities", {}))
        return {
            "engine": self.backend.name,
            "key_version_uid": loaded.key_version_uid,
            "packing_version": loaded.packing_version,
            "loaded_at": loaded.loaded_at.isoformat().replace("+00:00", "Z"),
            "descriptor": descriptor,
            "fingerprints": {
                "context": loaded.material.context_fingerprint,
                "public_key": loaded.material.public_key_fingerprint,
            },
            "capabilities": {**capabilities, "decrypt": False},
            "limits": {
                "max_batch_lines": self.max_batch_lines,
                "max_ciphertext_bytes": self.max_ciphertext_bytes,
            },
        }

    def close(self) -> None:
        with self._lock:
            self.backend.close()
            self._active_uid = None

    # -- key custody -------------------------------------------------------

    def _refused_error(self) -> KeyMaterialRefused:
        return KeyMaterialRefused(
            "This engine refused its key material and will not evaluate. "
            "Restart it once the key service has been corrected.",
            details={"reason": self._refusal},
        )

    def _assert_serving(self) -> None:
        if self._refusal:
            raise self._refused_error()

    def _refuse(self, reason: str, **fields: Any) -> NoReturn:
        """Latches this process into refusal. There is no path back."""
        self._refusal = reason
        self._logger.error(
            "refusing to serve: %s",
            reason,
            extra={"event": "security.key_material_refused", **fields},
        )
        raise self._refused_error()

    def _fetch_material(self) -> dict[str, Any]:
        url = f"{self.decryption_service_url}{KEY_ENDPOINT}"
        headers = {"X-Service-Token": self._service_token, "Accept": "application/json"}
        request_id = _request_id()
        if request_id:
            headers["X-Request-Id"] = request_id

        try:
            response = requests.get(url, headers=headers, timeout=self._key_fetch_timeout)
        except requests.Timeout as exc:
            raise UpstreamError(
                "The Finance Decryption Service did not publish evaluation keys in time.",
                code="key_service_timeout",
            ) from exc
        except requests.RequestException as exc:
            raise UpstreamError(
                "The Finance Decryption Service is unreachable; evaluation keys "
                "cannot be loaded.",
                code="key_service_unreachable",
            ) from exc

        if response.status_code != 200:
            raise UpstreamError(
                "The Finance Decryption Service refused to publish evaluation keys.",
                code="key_service_rejected",
                details={"upstream_status": response.status_code},
            )
        try:
            payload = response.json()
        except ValueError as exc:
            raise UpstreamError(
                "The Finance Decryption Service returned malformed key material.",
                code="key_material_malformed",
            ) from exc
        if not isinstance(payload, dict):
            raise UpstreamError(
                "The Finance Decryption Service returned malformed key material.",
                code="key_material_malformed",
            )
        return payload

    def _material_from(self, payload: Mapping[str, Any]) -> KeyMaterial:
        leaked = secret_field_paths(payload)
        if leaked:
            # Field *names* only: the values are exactly what must not be logged.
            self._refuse(
                "published key material contained secret key fields",
                fields=leaked,
                endpoint=KEY_ENDPOINT,
            )

        def _text(name: str, *, required: bool) -> str | None:
            value = payload.get(name)
            if value is None or value == "":
                if required:
                    raise UpstreamError(
                        f"Published key material is missing {name!r}.",
                        code="key_material_incomplete",
                    )
                return None
            if not isinstance(value, str):
                raise UpstreamError(
                    f"Published key material field {name!r} is not a string.",
                    code="key_material_malformed",
                )
            return value

        packing_version = _text("packing_version", required=True)
        if packing_version != PACKING_VERSION:
            raise UpstreamError(
                "The key service publishes a different packing version to the one "
                "this engine implements.",
                code="packing_version_mismatch",
                details={"expected": PACKING_VERSION, "published": packing_version},
            )

        params = payload.get("params")
        if isinstance(params, Mapping):
            self._assert_canonical_params(params)

        return KeyMaterial(
            key_version_uid=_text("key_version_uid", required=True) or "",
            packing_version=packing_version,
            params_b64=_text("params_b64", required=True) or "",
            galois_keys_b64=_text("galois_keys_b64", required=True) or "",
            relin_keys_b64=_text("relin_keys_b64", required=False),
            public_key_b64=_text("public_key_b64", required=False),
            context_fingerprint=_text("context_fingerprint", required=False),
            public_key_fingerprint=_text("public_key_fingerprint", required=False),
        )

    @staticmethod
    def _assert_canonical_params(params: Mapping[str, Any]) -> None:
        """Table 2.5 is fixed; a divergent context is a hard error, not a fallback."""
        problems: list[str] = []
        for key in ("polyModulusDegree", "scaleBits"):
            published = params.get(key)
            if published is not None and published != CKKS_PARAMS[key]:
                problems.append(f"{key} {published} != {CKKS_PARAMS[key]}")
        bits = params.get("coeffModulusBits")
        if bits is not None and list(bits) != list(CKKS_PARAMS["coeffModulusBits"]):
            problems.append(f"coeffModulusBits {list(bits)} != {CKKS_PARAMS['coeffModulusBits']}")
        if problems:
            raise UpstreamError(
                "The published CKKS parameters do not match the contract.",
                code="context_mismatch",
                details={"problems": problems},
            )

    def _load_from_key_service(self) -> LoadedContext:
        self._last_fetch_at = time.monotonic()
        material = self._material_from(self._fetch_material())
        descriptor = self.backend.load_material(material)

        capabilities = descriptor.get("capabilities", {}) if isinstance(descriptor, dict) else {}
        if capabilities.get("decrypt"):
            self._refuse(
                "the evaluation backend reported a decryption capability",
                key_version_uid=material.key_version_uid,
            )
        if descriptor.get("packingVersion") not in (None, PACKING_VERSION):
            raise UpstreamError(
                "The loaded context implements a different packing version.",
                code="packing_version_mismatch",
            )

        loaded = LoadedContext(
            key_version_uid=material.key_version_uid,
            packing_version=material.packing_version,
            material=material,
            descriptor=descriptor,
        )
        self._contexts[loaded.key_version_uid] = loaded
        self._active_uid = loaded.key_version_uid
        self._logger.info(
            "loaded evaluation key material",
            extra={
                "event": "engine.context_loaded",
                "key_version_uid": loaded.key_version_uid,
                "context_fingerprint": material.context_fingerprint,
                "engine": self.backend.name,
            },
        )
        return loaded

    def _activate(self, loaded: LoadedContext) -> LoadedContext:
        """Makes ``loaded`` the context the backend currently holds.

        Backends hold one context at a time, so switching key version means
        re-loading the cached material rather than keeping several alive.
        """
        if self._active_uid != loaded.key_version_uid:
            loaded.descriptor = self.backend.load_material(loaded.material)
            self._active_uid = loaded.key_version_uid
        return loaded

    def _may_refresh(self) -> bool:
        if self._last_fetch_at is None:
            return True
        return (time.monotonic() - self._last_fetch_at) >= self._refresh_cooldown

    def _ensure(self, key_version_uid: str | None) -> LoadedContext:
        with self._lock:
            self._assert_serving()

            if key_version_uid:
                cached = self._contexts.get(key_version_uid)
                if cached is not None:
                    return self._activate(cached)
            elif self._active_uid is not None:
                return self._contexts[self._active_uid]

            # Not cached. A rotation is the ordinary explanation, so re-read the
            # key service once -- but only after the cooldown, so an unknown key
            # version cannot be replayed to hammer it.
            if self._contexts and not self._may_refresh():
                raise KeyVersionMismatch(
                    "This engine holds evaluation keys for a different key version.",
                    details={
                        "requested": key_version_uid,
                        "loaded": self._active_uid,
                    },
                )

            loaded = self._load_from_key_service()
            if key_version_uid and loaded.key_version_uid != key_version_uid:
                raise KeyVersionMismatch(
                    "This engine holds evaluation keys for a different key version.",
                    details={
                        "requested": key_version_uid,
                        "loaded": loaded.key_version_uid,
                    },
                )
            return loaded

    # -- evaluation --------------------------------------------------------

    def _prepare_lines(self, lines: Sequence[Mapping[str, Any]]) -> list[BackendLine]:
        """Validates the request without ever putting ciphertext in a message."""
        if not isinstance(lines, (list, tuple)) or not lines:
            raise ValidationError(
                "At least one payroll line is required.", code="empty_batch"
            )
        if len(lines) > self.max_batch_lines:
            raise ValidationError(
                f"A batch may contain at most {self.max_batch_lines} lines.",
                code="batch_too_large",
                details={"line_count": len(lines), "limit": self.max_batch_lines},
            )

        prepared: list[BackendLine] = []
        seen: set[str] = set()
        for index, line in enumerate(lines):
            if not isinstance(line, Mapping):
                raise ValidationError(
                    f"lines[{index}] must be an object.", code="invalid_line"
                )

            raw_ref = line.get("line_ref")
            # The API tier keys lines by employee id, so an integer reference is
            # accepted and normalised rather than rejected on a technicality.
            if isinstance(raw_ref, int) and not isinstance(raw_ref, bool):
                raw_ref = str(raw_ref)
            if not isinstance(raw_ref, str) or not raw_ref.strip():
                raise ValidationError(
                    f"lines[{index}].line_ref is required.", code="invalid_line_ref"
                )
            line_ref = raw_ref.strip()
            if len(line_ref) > _MAX_LINE_REF:
                raise ValidationError(
                    f"lines[{index}].line_ref is too long.", code="invalid_line_ref"
                )
            if line_ref in seen:
                raise ValidationError(
                    f"lines[{index}].line_ref repeats an earlier line.",
                    code="duplicate_line_ref",
                )
            seen.add(line_ref)

            ciphertext_b64 = line.get("ciphertext_b64")
            if not isinstance(ciphertext_b64, str) or not ciphertext_b64:
                raise CiphertextRejected(
                    f"lines[{index}].ciphertext_b64 is required.",
                )
            try:
                raw = base64.b64decode(ciphertext_b64, validate=True)
            except (binascii.Error, ValueError) as exc:
                raise CiphertextRejected(
                    f"lines[{index}].ciphertext_b64 is not valid base64."
                ) from exc
            if not raw:
                raise CiphertextRejected(f"lines[{index}].ciphertext_b64 is empty.")
            if len(raw) > self.max_ciphertext_bytes:
                raise CiphertextRejected(
                    f"lines[{index}].ciphertext_b64 exceeds the size limit.",
                    details={"bytes": len(raw), "limit": self.max_ciphertext_bytes},
                )

            prepared.append(
                BackendLine(
                    line_ref=line_ref,
                    ciphertext_b64=ciphertext_b64,
                    size_bytes=len(raw),
                )
            )
        return prepared

    @staticmethod
    def _digest(ciphertext_b64: str) -> str:
        return hashlib.sha256(base64.b64decode(ciphertext_b64)).hexdigest()

    def compute_net_pay(
        self,
        key_version_uid: str,
        lines: Sequence[Mapping[str, Any]],
        *,
        batch_uid: str | None = None,
    ) -> dict[str, Any]:
        """Per-line encrypted net pay plus the homomorphically summed aggregate."""
        prepared = self._prepare_lines(lines)
        bytes_in = sum(line.size_bytes for line in prepared)
        started_at = time.perf_counter()

        with self._lock:
            loaded = self._ensure(key_version_uid)
            result = self.backend.evaluate_batch(prepared)

        returned = {line.line_ref for line in result.lines}
        if returned != {line.line_ref for line in prepared}:
            raise EvaluationFailed(
                "The evaluation backend returned a different set of lines.",
                code="line_set_mismatch",
            )

        total_duration_ms = (time.perf_counter() - started_at) * 1000.0
        evaluate_ms = sum(line.duration_ms for line in result.lines)
        bytes_out = sum(line.size_bytes for line in result.lines)

        self._logger.info(
            "computed net pay on ciphertext",
            extra={
                "event": "engine.compute_net_pay",
                "batch_uid": batch_uid,
                "key_version_uid": loaded.key_version_uid,
                "line_count": len(prepared),
                "ciphertext_bytes_in": bytes_in,
                "ciphertext_bytes_out": bytes_out + result.aggregate.size_bytes,
                "evaluate_ms": round(evaluate_ms, 3),
                "aggregate_ms": round(result.aggregate.duration_ms, 3),
                "total_ms": round(total_duration_ms, 3),
                "aggregate_sha256": self._digest(result.aggregate.ciphertext_b64),
            },
        )

        return {
            "batch_uid": batch_uid,
            "engine": self.backend.name,
            "key_version_uid": loaded.key_version_uid,
            "packing_version": loaded.packing_version,
            "line_count": len(result.lines),
            "lines": [
                {
                    "line_ref": line.line_ref,
                    "net_pay_ct_b64": line.ciphertext_b64,
                    "bytes": line.size_bytes,
                    "sha256": self._digest(line.ciphertext_b64),
                    "duration_ms": round(line.duration_ms, 3),
                }
                for line in result.lines
            ],
            "aggregate": {
                "ciphertext_b64": result.aggregate.ciphertext_b64,
                "bytes": result.aggregate.size_bytes,
                "sha256": self._digest(result.aggregate.ciphertext_b64),
                "duration_ms": round(result.aggregate.duration_ms, 3),
            },
            "evaluate_duration_ms": round(evaluate_ms, 3),
            "total_duration_ms": round(total_duration_ms, 3),
            "ciphertext_bytes_in": bytes_in,
            "ciphertext_bytes_out": bytes_out + result.aggregate.size_bytes,
            "operations": dict(result.operations),
        }
