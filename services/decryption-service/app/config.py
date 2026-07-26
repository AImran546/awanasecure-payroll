"""Configuration for the Finance Decryption Service.

Everything sensitive comes from the environment and nothing has a default: a
service that can start without ``BANK_KEK`` is a service that can start with a
guessable one. ``BANK_KEK`` itself is deliberately *not* copied into
``app.config`` -- it is read at the moment of use by
``EnvelopeCipher.from_env`` so that a configuration dump, a debug page or an
error handler has nothing to leak.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

#: Environment variable holding the base64 AES-256 key-encryption key that
#: seals the CKKS secret key at rest. Referenced by name, never by value.
KEK_VARIABLE = "BANK_KEK"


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


@dataclass
class Config:
    environment: str = field(default_factory=lambda: _optional("APP_ENV", "development"))
    debug: bool = field(default_factory=lambda: _flag("FLASK_DEBUG", False))

    #: Points at ``awana_bank``, which is a different database from the one the
    #: payroll API uses. Sharing one would put ciphertext and secret key
    #: metadata behind a single credential.
    database_url: str = field(default_factory=lambda: _require("DATABASE_URL"))
    sql_echo: bool = field(default_factory=lambda: _flag("SQL_ECHO", False))

    #: Inbound service-to-service token presented by the payroll API.
    service_token: str = field(default_factory=lambda: _require("SERVICE_TOKEN"))

    bank_sim_url: str = field(
        default_factory=lambda: _optional("BANK_SIM_URL", "http://127.0.0.1:8004")
    )
    #: Outbound channel token for the external bank simulator. The bank sits
    #: outside the company trust boundary, so this is not the service token.
    bank_sim_token: str = field(default_factory=lambda: _require("BANK_SIM_TOKEN"))
    upstream_timeout_seconds: int = field(
        default_factory=lambda: _int("UPSTREAM_TIMEOUT_SECONDS", 120)
    )

    max_batch_lines: int = field(default_factory=lambda: _int("MAX_BATCH_LINES", 500))
    max_content_length: int = field(
        default_factory=lambda: _int("MAX_CONTENT_LENGTH_BYTES", 128 * 1024 * 1024)
    )
    seal_timeout_seconds: int = field(
        default_factory=lambda: _int("SEAL_TIMEOUT_SECONDS", 600)
    )

    payment_currency: str = field(
        default_factory=lambda: _optional("PAYMENT_CURRENCY", "MYR")
    )
    organisation_name: str = field(
        default_factory=lambda: _optional("ORGANISATION_NAME", "AwanaSecure Sdn Bhd")
    )

    def __post_init__(self) -> None:
        # Fail at start-up rather than at the first decryption, when a payroll
        # run is already half way through its approval chain.
        if not os.environ.get(KEK_VARIABLE, "").strip():
            raise ConfigError(
                f"{KEK_VARIABLE} is not set. Generate one with "
                "`python -c \"import base64,os;"
                'print(base64.b64encode(os.urandom(32)).decode())"`.'
            )

    def as_flask(self) -> dict[str, object]:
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
