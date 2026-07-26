"""Configuration for the payroll application API.

Everything sensitive comes from the environment. There is no default secret in
this file: a missing value raises at start-up rather than silently falling back
to something guessable. See .env.example for the full list.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import timedelta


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

    database_url: str = field(default_factory=lambda: _require("DATABASE_URL"))
    sql_echo: bool = field(default_factory=lambda: _flag("SQL_ECHO", False))

    jwt_secret: str = field(default_factory=lambda: _require("JWT_SECRET_KEY"))
    access_token_minutes: int = field(
        default_factory=lambda: _int("JWT_ACCESS_MINUTES", 15)
    )
    refresh_token_days: int = field(default_factory=lambda: _int("JWT_REFRESH_DAYS", 1))
    step_up_seconds: int = field(default_factory=lambda: _int("STEP_UP_TTL_SECONDS", 300))

    #: Envelope key for employee bank-account data. Not a CKKS key.
    field_encryption_key: str = field(
        default_factory=lambda: _require("FIELD_ENCRYPTION_KEY")
    )

    he_engine_url: str = field(
        default_factory=lambda: _optional("HE_ENGINE_URL", "http://127.0.0.1:8002")
    )
    decryption_service_url: str = field(
        default_factory=lambda: _optional(
            "DECRYPTION_SERVICE_URL", "http://127.0.0.1:8003"
        )
    )
    service_token: str = field(default_factory=lambda: _require("SERVICE_TOKEN"))
    upstream_timeout_seconds: int = field(
        default_factory=lambda: _int("UPSTREAM_TIMEOUT_SECONDS", 300)
    )

    cors_origins: list[str] = field(
        default_factory=lambda: [
            origin.strip()
            for origin in _optional("CORS_ORIGINS", "http://localhost:5173").split(",")
            if origin.strip()
        ]
    )
    cookie_secure: bool = field(default_factory=lambda: _flag("COOKIE_SECURE", False))
    rate_limit_storage_uri: str = field(
        default_factory=lambda: _optional("RATE_LIMIT_STORAGE_URI", "memory://")
    )
    login_rate_limit: str = field(
        default_factory=lambda: _optional("LOGIN_RATE_LIMIT", "10 per minute")
    )
    default_rate_limit: str = field(
        default_factory=lambda: _optional("DEFAULT_RATE_LIMIT", "300 per minute")
    )
    max_login_failures: int = field(
        default_factory=lambda: _int("MAX_LOGIN_FAILURES", 5)
    )
    lockout_minutes: int = field(default_factory=lambda: _int("LOCKOUT_MINUTES", 15))
    max_batch_lines: int = field(default_factory=lambda: _int("MAX_BATCH_LINES", 500))
    max_content_length: int = field(
        default_factory=lambda: _int("MAX_CONTENT_LENGTH_BYTES", 64 * 1024 * 1024)
    )

    def as_flask(self) -> dict[str, object]:
        return {
            "ENV": self.environment,
            "DEBUG": self.debug,
            "TESTING": False,
            "SECRET_KEY": self.jwt_secret,
            "JWT_SECRET_KEY": self.jwt_secret,
            "JWT_TOKEN_LOCATION": ["cookies", "headers"],
            "JWT_COOKIE_SECURE": self.cookie_secure,
            "JWT_COOKIE_SAMESITE": "Strict",
            "JWT_COOKIE_CSRF_PROTECT": True,
            "JWT_CSRF_IN_COOKIES": True,
            "JWT_ACCESS_COOKIE_PATH": "/",
            "JWT_REFRESH_COOKIE_PATH": "/api/v1/auth",
            "JWT_ACCESS_TOKEN_EXPIRES": timedelta(minutes=self.access_token_minutes),
            "JWT_REFRESH_TOKEN_EXPIRES": timedelta(days=self.refresh_token_days),
            "JSON_SORT_KEYS": True,
            "MAX_CONTENT_LENGTH": self.max_content_length,
            "PROPAGATE_EXCEPTIONS": False,
        }


def load_config() -> Config:
    return Config()
