"""Configuration for the ciphertext-only HE processing engine.

Everything sensitive comes from the environment; there is no default service
token, because a default would end up in the repository and then in a
deployment. The engine deliberately has no database URL, no JWT secret and no
envelope key: it stores nothing and authenticates no human being.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field


class ConfigError(RuntimeError):
    pass


def _require(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigError(
            f"{name} is not set. Copy .env.example to .env and fill it in, or run "
            "`python scripts/generate_secrets.py`."
        )
    return value


def _optional(name: str, default: str) -> str:
    return os.environ.get(name, default).strip() or default


def _flag(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {raw!r}.") from exc


#: Backends this build knows how to construct. ``seal`` drives the shared
#: node-seal worker and is the only one exercised by CI; see section 9 of
#: docs/build-contract.md.
BACKENDS = ("seal", "tenseal")


@dataclass
class Config:
    environment: str = field(default_factory=lambda: _optional("APP_ENV", "development"))
    debug: bool = field(default_factory=lambda: _flag("FLASK_DEBUG", False))
    log_level: str = field(default_factory=lambda: _optional("LOG_LEVEL", "INFO").upper())

    backend: str = field(default_factory=lambda: _optional("HE_BACKEND", "seal").lower())

    decryption_service_url: str = field(
        default_factory=lambda: _optional(
            "DECRYPTION_SERVICE_URL", "http://127.0.0.1:8003"
        )
    )
    service_token: str = field(default_factory=lambda: _require("SERVICE_TOKEN"))

    #: Fetching relinearisation and Galois keys moves several megabytes.
    key_fetch_timeout_seconds: int = field(
        default_factory=lambda: _int("KEY_FETCH_TIMEOUT_SECONDS", 120)
    )
    #: How long one batch may occupy the evaluation backend.
    evaluation_timeout_seconds: int = field(
        default_factory=lambda: _int("EVALUATION_TIMEOUT_SECONDS", 600)
    )
    #: A key rotation is discovered by re-reading the key service, but only this
    #: often, so an unknown key version cannot be used to hammer it.
    key_refresh_cooldown_seconds: int = field(
        default_factory=lambda: _int("KEY_REFRESH_COOLDOWN_SECONDS", 30)
    )

    max_batch_lines: int = field(default_factory=lambda: _int("MAX_BATCH_LINES", 500))
    #: One packed ciphertext at polyModulusDegree 8192 is a few hundred kilobytes;
    #: this bound only exists to reject obvious garbage before SEAL sees it.
    max_ciphertext_bytes: int = field(
        default_factory=lambda: _int("MAX_CIPHERTEXT_BYTES", 8 * 1024 * 1024)
    )
    max_content_length: int = field(
        default_factory=lambda: _int("MAX_CONTENT_LENGTH_BYTES", 512 * 1024 * 1024)
    )

    #: Explicit path to services/sealbridge/src/worker.mjs. Only needed when
    #: awana-common is installed non-editable and cannot resolve its sibling.
    sealbridge_worker: str = field(
        default_factory=lambda: _optional("SEALBRIDGE_WORKER", "")
    )

    port: int = field(default_factory=lambda: _int("HE_ENGINE_PORT", 8002))

    def __post_init__(self) -> None:
        if self.backend not in BACKENDS:
            raise ConfigError(
                f"HE_BACKEND must be one of {', '.join(BACKENDS)}, got {self.backend!r}."
            )

    def as_flask(self) -> dict[str, object]:
        # No SECRET_KEY and no cookie settings: this tier has no sessions and no
        # browser clients, only service-to-service calls bearing X-Service-Token.
        return {
            "ENV": self.environment,
            "DEBUG": self.debug,
            "TESTING": False,
            "JSON_SORT_KEYS": True,
            "MAX_CONTENT_LENGTH": self.max_content_length,
            "PROPAGATE_EXCEPTIONS": False,
        }


def load_config() -> Config:
    return Config()
