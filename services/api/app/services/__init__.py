"""Domain services shared by the API blueprints.

A view in this application is a thin shell: parse, authorise, delegate, audit.
The rules that decide what a payroll batch *is* -- how its ciphertext is
hashed, how its signature is re-verified, what Finance is allowed to see --
live here so that three blueprints cannot drift on the same question.
"""

from __future__ import annotations

from app.services import batch_service

__all__ = ["batch_service"]
