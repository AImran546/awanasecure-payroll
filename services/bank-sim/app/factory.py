"""Application factory and in-memory ledger for the bank simulator.

State lives in the process rather than in a database. The simulator exists to
exercise the release path and its failure branch; giving it durable storage
would imply the prototype makes promises about the bank's records that it has
no business making. ``PaymentLedger`` is therefore explicit about being a
simulation, and is thread-safe because Flask serves concurrent requests.
"""

from __future__ import annotations

import os
import secrets
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from flask import Flask, jsonify
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix


def apply_proxy_fix(app: Flask, *, variable: str = "TRUSTED_PROXY_HOPS") -> int:
    """Local copy of awana_common.proxy, deliberately not imported.

    The bank sits outside the company trust boundary and shares no code with
    it: this image carries no shared package, no Node runtime, no SEAL worker
    and no database driver. Importing the common package for fifteen lines
    would trade that isolation for a saving that does not exist.

    Off unless TRUSTED_PROXY_HOPS says a proxy is genuinely in front, because
    X-Forwarded-* is spoofable by anything that can reach the socket directly.
    """
    raw = (os.environ.get(variable) or "").strip()
    if raw == "":
        return 0
    try:
        hops = int(raw)
    except ValueError as exc:
        raise RuntimeError(f"{variable} must be an integer, got {raw!r}.") from exc
    if hops <= 0:
        return 0

    app.wsgi_app = ProxyFix(
        app.wsgi_app, x_for=hops, x_proto=hops, x_host=hops, x_port=0, x_prefix=0
    )
    return hops


class ConfigError(RuntimeError):
    pass


class BankError(Exception):
    """An error the bank is willing to describe to its counterparty."""

    status_code = 400

    def __init__(self, message: str, *, code: str, status_code: int | None = None):
        super().__init__(message)
        self.message = message
        self.code = code
        if status_code is not None:
            self.status_code = status_code

    def to_dict(self) -> dict[str, Any]:
        return {"error": {"code": self.code, "message": self.message}}


def _require(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ConfigError(
            f"{name} is not set. The bank simulator refuses to run with an "
            "unauthenticated channel."
        )
    return value


def utcnow() -> datetime:
    return datetime.now(tz=timezone.utc)


@dataclass(frozen=True)
class ReceivedInstruction:
    reference: str
    batch_reference: str
    status: str
    currency: str
    total_amount: str
    line_count: int
    originator: str | None
    value_date: str | None
    received_at: str
    message: str
    payload_sha256: str
    lines: tuple[dict[str, str], ...] = field(default=())

    def summary(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("lines")
        return data

    def receipt(self) -> dict[str, Any]:
        return {
            "reference": self.reference,
            "status": self.status,
            "received_at": self.received_at,
            "batch_reference": self.batch_reference,
            "total_amount": self.total_amount,
            "line_count": self.line_count,
            "message": self.message,
        }


class PaymentLedger:
    """Simulated bank ledger: idempotent per batch reference."""

    def __init__(self, bank_code: str = "MYBK") -> None:
        self.bank_code = bank_code
        self._lock = threading.Lock()
        self._by_reference: dict[str, ReceivedInstruction] = {}
        self._by_batch: dict[str, str] = {}

    def new_reference(self, value_date: str | None) -> str:
        stamp = (value_date or utcnow().date().isoformat()).replace("-", "")[:8]
        return f"{self.bank_code}-{stamp}-{secrets.token_hex(4).upper()}"

    def record(
        self, instruction: ReceivedInstruction
    ) -> tuple[ReceivedInstruction, bool]:
        """Returns ``(stored, created)``.

        A repeat of an identical file returns the original reference. A
        *different* file under a batch reference the bank has already settled is
        a conflict, not a second payment.
        """
        with self._lock:
            existing_reference = self._by_batch.get(instruction.batch_reference)
            if existing_reference is not None:
                existing = self._by_reference[existing_reference]
                if existing.payload_sha256 != instruction.payload_sha256:
                    raise BankError(
                        "This batch reference was already settled with different "
                        "contents.",
                        code="instruction_conflict",
                        status_code=409,
                    )
                return existing, False
            self._by_reference[instruction.reference] = instruction
            self._by_batch[instruction.batch_reference] = instruction.reference
            return instruction, True

    def by_reference(self, reference: str) -> ReceivedInstruction | None:
        with self._lock:
            return self._by_reference.get(reference)

    def all(self) -> list[ReceivedInstruction]:
        with self._lock:
            return sorted(
                self._by_reference.values(), key=lambda item: item.received_at
            )

    def clear(self) -> None:
        with self._lock:
            self._by_reference.clear()
            self._by_batch.clear()


def create_app(**overrides: Any) -> Flask:
    from app.routes import admin_bp, bp, health_bp

    app = Flask(__name__)
    app.config.update(
        TESTING=False,
        JSON_SORT_KEYS=True,
        MAX_CONTENT_LENGTH=32 * 1024 * 1024,
        PROPAGATE_EXCEPTIONS=False,
        BANK_CODE=os.environ.get("BANK_CODE", "MYBK").strip() or "MYBK",
        BANK_NAME=os.environ.get("BANK_NAME", "Bank Simulasi Malaysia").strip(),
        BANK_CHANNEL_TOKEN=_require("BANK_CHANNEL_TOKEN"),
        BANK_ADMIN_TOKEN=_require("BANK_ADMIN_TOKEN"),
    )
    app.config.update(overrides)

    app.extensions["ledger"] = PaymentLedger(app.config["BANK_CODE"])

    @app.errorhandler(BankError)
    def _bank_error(error: BankError):
        return jsonify(error.to_dict()), error.status_code

    @app.errorhandler(HTTPException)
    def _http(error: HTTPException):
        return (
            jsonify(
                {
                    "error": {
                        "code": (error.name or "http_error").lower().replace(" ", "_"),
                        "message": error.description or "Request failed.",
                    }
                }
            ),
            error.code or 500,
        )

    @app.errorhandler(Exception)
    def _unhandled(error: Exception):
        app.logger.error("unhandled %s", type(error).__name__)
        return (
            jsonify(
                {
                    "error": {
                        "code": "internal_error",
                        "message": "The request could not be completed.",
                    }
                }
            ),
            500,
        )

    app.register_blueprint(health_bp)
    app.register_blueprint(bp)
    app.register_blueprint(admin_bp)

    # Behind the platform's TLS terminator in production. Off unless
    # TRUSTED_PROXY_HOPS says a proxy is genuinely in front, because
    # X-Forwarded-* is spoofable by anything that reaches the socket directly.
    hops = apply_proxy_fix(app)
    if hops:
        app.logger.info("trusting %d reverse-proxy hop(s) for scheme and client IP", hops)

    return app
