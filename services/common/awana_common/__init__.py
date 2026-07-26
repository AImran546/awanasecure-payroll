"""Shared primitives for the AwanaSecure encrypted payroll services.

Nothing in this package may hold, derive or transport CKKS secret key material.
The Finance Decryption Service imports the same helpers but supplies its own
key custody layer.
"""

from awana_common.canonical import canonical_bytes, canonical_json, sha256_hex
from awana_common.envelope import EnvelopeCipher
from awana_common.errors import (
    AwanaError,
    ConflictError,
    ForbiddenError,
    NotFoundError,
    UnauthorizedError,
    ValidationError,
    WorkflowError,
)
from awana_common.signing import (
    SigningKeyBundle,
    generate_signing_key,
    sign_payload,
    unwrap_signing_key,
    verify_payload,
    wrap_signing_key,
)
from awana_common.slots import (
    BLOCK_SIZE,
    CKKS_PARAMS,
    NET_PAY_WEIGHTS,
    PACKING_VERSION,
    SLOT_ORDER,
    net_pay_from_components,
)

__all__ = [
    "AwanaError",
    "BLOCK_SIZE",
    "CKKS_PARAMS",
    "ConflictError",
    "EnvelopeCipher",
    "ForbiddenError",
    "NET_PAY_WEIGHTS",
    "NotFoundError",
    "PACKING_VERSION",
    "SLOT_ORDER",
    "SigningKeyBundle",
    "UnauthorizedError",
    "ValidationError",
    "WorkflowError",
    "canonical_bytes",
    "canonical_json",
    "generate_signing_key",
    "net_pay_from_components",
    "sha256_hex",
    "sign_payload",
    "unwrap_signing_key",
    "verify_payload",
    "wrap_signing_key",
]
