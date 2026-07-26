#!/usr/bin/env python
"""Emit docs/api/openapi.yaml from the live Flask route map.

Generated rather than hand-written so it cannot drift from the code: the paths,
methods and the roles permitted on each endpoint are read from the app itself,
including the `__required_roles__` attribute that `@require_roles` attaches to
every protected view.

    python scripts/generate_openapi.py
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services" / "api"))
sys.path.insert(0, str(ROOT / "services" / "common"))

try:
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env", override=False)
except ImportError:  # pragma: no cover
    pass

OUTPUT = ROOT / "docs" / "api" / "openapi.yaml"

TAGS = {
    "auth": "Authentication, step-up re-authentication and approval keys",
    "admin": "User, role and key-version administration",
    "employees": "Employee register (FR2)",
    "operational": "Attendance, leave, claims and overtime (FR3)",
    "payroll": "Payroll batches, encryption and signing (FR4-FR8)",
    "finance": "Finance review, authorisation, decryption and release (FR9, FR10)",
    "reports": "Metadata summaries and post-decryption outputs (FR11)",
    "system": "Health and published cryptographic context",
}

DESCRIPTION = """\
Application API for the AwanaSecure homomorphically encrypted payroll prototype.

**Trust boundary.** This service holds no CKKS key material of any kind. Salary
components arrive as CKKS ciphertext produced in the HR browser, are stored as
BYTEA, and are evaluated by a separate HE engine that holds only public and
evaluation keys. The CKKS secret key exists solely inside the Finance
Decryption Service. The single authorised plaintext monetary value in this API
is `signed_control_total`, a batch-level aggregate covered by the HR Checker's
signature.

**Authentication.** `POST /api/v1/auth/login` sets an HttpOnly, `SameSite=Strict`
JWT cookie plus a CSRF cookie. Every state-changing request must echo the CSRF
cookie in the `X-CSRF-TOKEN` header. Access tokens are short lived; refresh
tokens rotate and reuse of a revoked refresh token revokes the whole family.

**Authorisation.** Every protected endpoint carries an explicit server-side role
check. The `x-required-roles` extension on each operation below is read from
that check, not from documentation.

**Errors.** `{"error": {"code": "...", "message": "...", "details": {...}}}`.
Messages never contain a salary figure, a credential or an internal identifier.
"""


def path_template(rule: str) -> str:
    """Flask `<int:batch_id>` -> OpenAPI `{batch_id}`."""
    return re.sub(r"<(?:[^:<>]+:)?([^<>]+)>", r"{\1}", rule)


def parameters_for(rule: str) -> list[dict[str, Any]]:
    parameters: list[dict[str, Any]] = []
    for converter, name in re.findall(r"<(?:([^:<>]+):)?([^<>]+)>", rule):
        parameters.append(
            {
                "name": name,
                "in": "path",
                "required": True,
                "schema": {"type": "integer" if converter == "int" else "string"},
            }
        )
    return parameters


def summarise(doc: str | None) -> tuple[str, str]:
    if not doc:
        return "", ""
    lines = [line.strip() for line in doc.strip().splitlines()]
    summary = lines[0]
    body = "\n".join(lines[1:]).strip()
    return summary, body


def build(app) -> dict[str, Any]:
    paths: dict[str, dict[str, Any]] = {}

    for rule in sorted(app.url_map.iter_rules(), key=lambda item: str(item)):
        if rule.endpoint == "static":
            continue
        view = app.view_functions[rule.endpoint]
        roles = sorted(getattr(view, "__required_roles__", []) or [])
        tag = rule.endpoint.split(".", 1)[0]
        summary, description = summarise(view.__doc__)

        template = path_template(str(rule))
        entry = paths.setdefault(template, {})
        shared = parameters_for(str(rule))
        if shared:
            entry["parameters"] = shared

        for method in sorted(rule.methods - {"HEAD", "OPTIONS"}):
            operation: dict[str, Any] = {
                "operationId": f"{method.lower()}_{rule.endpoint.replace('.', '_')}",
                "tags": [tag],
                "summary": summary or rule.endpoint.replace(".", " "),
                "responses": {
                    "200": {
                        "description": "Success",
                        "content": {"application/json": {"schema": {"type": "object"}}},
                    },
                    "400": {"$ref": "#/components/responses/Error"},
                    "401": {"$ref": "#/components/responses/Error"},
                    "403": {"$ref": "#/components/responses/Error"},
                    "409": {"$ref": "#/components/responses/Error"},
                    "422": {"$ref": "#/components/responses/Error"},
                    "429": {"$ref": "#/components/responses/Error"},
                },
            }
            if description:
                operation["description"] = description
            if roles:
                operation["x-required-roles"] = roles
                operation["security"] = [{"sessionCookie": [], "csrfHeader": []}]
            elif rule.endpoint.startswith("auth.") or rule.endpoint == "system.health":
                operation["security"] = []
            else:
                operation["security"] = [{"sessionCookie": []}]

            if method in {"POST", "PATCH", "PUT"}:
                operation["requestBody"] = {
                    "required": True,
                    "content": {"application/json": {"schema": {"type": "object"}}},
                }
            entry[method.lower()] = operation

    return {
        "openapi": "3.1.0",
        "info": {
            "title": "AwanaSecure Payroll API",
            "version": "1.0.0",
            "description": DESCRIPTION,
            "license": {"name": "Final-year project prototype"},
        },
        "servers": [
            {"url": "http://127.0.0.1:8001", "description": "Local development"},
        ],
        "tags": [{"name": name, "description": text} for name, text in TAGS.items()],
        "components": {
            "securitySchemes": {
                "sessionCookie": {
                    "type": "apiKey",
                    "in": "cookie",
                    "name": "access_token_cookie",
                    "description": "HttpOnly, Secure, SameSite=Strict JWT set by /auth/login.",
                },
                "csrfHeader": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-CSRF-TOKEN",
                    "description": "Echo of the csrf_access_token cookie. Required on every state-changing request.",
                },
            },
            "responses": {
                "Error": {
                    "description": "Error",
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/Error"}
                        }
                    },
                }
            },
            "schemas": {
                "Error": {
                    "type": "object",
                    "required": ["error"],
                    "properties": {
                        "error": {
                            "type": "object",
                            "required": ["code", "message"],
                            "properties": {
                                "code": {"type": "string"},
                                "message": {"type": "string"},
                                "details": {"type": "object"},
                            },
                        }
                    },
                },
                "Money": {
                    "type": "string",
                    "pattern": r"^-?\d+\.\d{2}$",
                    "description": "A monetary amount as a fixed two-decimal string. Never a float.",
                    "example": "51615.45",
                },
                "CiphertextLine": {
                    "type": "object",
                    "required": ["employee_id", "ciphertext_b64"],
                    "properties": {
                        "employee_id": {"type": "integer"},
                        "ciphertext_b64": {
                            "type": "string",
                            "description": "Microsoft SEAL CKKS ciphertext, base64 of the zlib-compressed native serialisation, produced in the HR browser.",
                        },
                    },
                },
            },
        },
        "paths": paths,
    }


def to_yaml(value: Any, indent: int = 0) -> str:
    """A tiny YAML emitter, so the repository needs no YAML dependency."""
    pad = "  " * indent
    if isinstance(value, dict):
        if not value:
            return "{}"
        lines = []
        for key, item in value.items():
            rendered = to_yaml(item, indent + 1)
            if isinstance(item, (dict, list)) and item:
                lines.append(f"{pad}{yaml_key(key)}:\n{rendered}")
            else:
                lines.append(f"{pad}{yaml_key(key)}: {rendered}")
        return "\n".join(lines)
    if isinstance(value, list):
        if not value:
            return "[]"
        lines = []
        for item in value:
            rendered = to_yaml(item, indent + 1)
            if isinstance(item, (dict, list)) and item:
                stripped = rendered[len(pad) + 2 :]
                lines.append(f"{pad}- {stripped.lstrip()}" if False else f"{pad}-\n{rendered}")
            else:
                lines.append(f"{pad}- {rendered}")
        return "\n".join(lines)
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if "\n" in text:
        body = "\n".join(f"{pad}  {line}" for line in text.splitlines())
        return f"|-\n{body}"
    return json.dumps(text)


def yaml_key(key: str) -> str:
    return key if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", key) else json.dumps(key)


def main() -> int:
    from app.factory import create_app

    app = create_app(TESTING_DISABLE_RATE_LIMIT=True)
    document = build(app)

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    header = (
        "# Generated by scripts/generate_openapi.py from the live Flask route map.\n"
        "# Do not edit by hand: regenerate after changing a route or a role check.\n"
    )
    OUTPUT.write_text(header + to_yaml(document) + "\n", encoding="utf-8")

    operations = sum(
        1
        for path in document["paths"].values()
        for key in path
        if key != "parameters"
    )
    print(f"Wrote {OUTPUT}")
    print(f"  {len(document['paths'])} paths, {operations} operations")
    protected = sum(
        1
        for path in document["paths"].values()
        for key, operation in path.items()
        if key != "parameters" and operation.get("x-required-roles")
    )
    print(f"  {protected} operations carry an explicit server-side role check")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
