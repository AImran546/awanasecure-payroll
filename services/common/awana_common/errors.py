"""Application error types with safe, non-leaking messages.

Error text returned to a client must never contain a salary figure, a stack
frame, a SQL fragment or a hint about which half of a credential pair was
wrong. Anything sensitive belongs in the audit log, not the response body.
"""

from __future__ import annotations

from typing import Any


class AwanaError(Exception):
    status_code = 400
    code = "bad_request"

    def __init__(
        self,
        message: str | None = None,
        *,
        code: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message or self.__class__.__doc__ or self.code)
        self.message = message or "Request could not be processed."
        if code:
            self.code = code
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        body: dict[str, Any] = {"error": {"code": self.code, "message": self.message}}
        if self.details:
            body["error"]["details"] = self.details
        return body


class ValidationError(AwanaError):
    status_code = 422
    code = "validation_failed"


class UnauthorizedError(AwanaError):
    status_code = 401
    code = "unauthorized"


class ForbiddenError(AwanaError):
    status_code = 403
    code = "forbidden"


class NotFoundError(AwanaError):
    status_code = 404
    code = "not_found"


class ConflictError(AwanaError):
    status_code = 409
    code = "conflict"


class WorkflowError(AwanaError):
    """An illegal payroll workflow transition."""

    status_code = 409
    code = "illegal_transition"


class RateLimitedError(AwanaError):
    status_code = 429
    code = "rate_limited"


class UpstreamError(AwanaError):
    status_code = 502
    code = "upstream_unavailable"
