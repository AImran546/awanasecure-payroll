#!/usr/bin/env python
"""Emit a filled-in .env from .env.example.

Usage:
    python scripts/generate_secrets.py            # print to stdout
    python scripts/generate_secrets.py --write    # write ./.env (refuses to clobber)

Every secret is fresh random material from os.urandom. Nothing is derived from a
seed, a timestamp or a hostname, so two runs never produce the same file.
"""

from __future__ import annotations

import argparse
import base64
import os
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / ".env.example"
TARGET = ROOT / ".env"

WORDS = (
    "amber bright cedar dune ember frost grove harbor indigo jasper kestrel "
    "lumen marsh nimbus onyx pewter quarry ribbon slate thistle umber verdant "
    "willow xenon yarrow zephyr"
).split()


def passphrase(words: int = 4) -> str:
    return "-".join(secrets.choice(WORDS) for _ in range(words)) + f"-{secrets.randbelow(100):02d}"


def strong_password() -> str:
    """Meets the API password policy: 12+ chars, mixed case, digit, symbol."""
    alphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    body = "".join(secrets.choice(alphabet) for _ in range(14))
    return f"{body}!{secrets.randbelow(90) + 10}"


def b64_key(length: int = 32) -> str:
    return base64.b64encode(os.urandom(length)).decode("ascii")


def build_values(*, db_password: str) -> dict[str, str]:
    return {
        "POSTGRES_PASSWORD": db_password,
        "DATABASE_URL": (
            f"postgresql+psycopg://awana:{db_password}@"
            f"{os.environ.get('POSTGRES_HOST', '127.0.0.1')}:"
            f"{os.environ.get('POSTGRES_PORT', '5432')}/awana_payroll"
        ),
        "BANK_DATABASE_URL": (
            f"postgresql+psycopg://awana_bank:{db_password}@"
            f"{os.environ.get('POSTGRES_HOST', '127.0.0.1')}:"
            f"{os.environ.get('POSTGRES_PORT', '5432')}/awana_bank"
        ),
        "TEST_DATABASE_URL": (
            f"postgresql+psycopg://awana:{db_password}@"
            f"{os.environ.get('POSTGRES_HOST', '127.0.0.1')}:"
            f"{os.environ.get('POSTGRES_PORT', '5432')}/awana_payroll_test"
        ),
        "JWT_SECRET_KEY": secrets.token_hex(32),
        "FIELD_ENCRYPTION_KEY": b64_key(),
        "SERVICE_TOKEN": secrets.token_urlsafe(48),
        "BANK_KEK": b64_key(),
        "BANK_ADMIN_TOKEN": secrets.token_urlsafe(32),
        "BANK_CHANNEL_TOKEN": secrets.token_urlsafe(40),
        "SEED_DEFAULT_PASSWORD": strong_password(),
        "SEED_SIGNING_PASSPHRASE": passphrase(),
    }


def render(values: dict[str, str]) -> str:
    lines: list[str] = []
    for line in TEMPLATE.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in line:
            key = line.split("=", 1)[0].strip()
            if key in values:
                lines.append(f"{key}={values[key]}")
                continue
        lines.append(line)
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="write ./.env")
    parser.add_argument("--force", action="store_true", help="overwrite an existing .env")
    parser.add_argument(
        "--db-password",
        default=None,
        help="database password to embed (default: generate one)",
    )
    args = parser.parse_args()

    if not TEMPLATE.exists():
        print(f"missing template: {TEMPLATE}", file=sys.stderr)
        return 1

    values = build_values(db_password=args.db_password or strong_password())
    content = render(values)

    if args.write:
        if TARGET.exists() and not args.force:
            print(
                f"{TARGET} already exists. Re-run with --force to replace it "
                "(this invalidates existing sessions and sealed values).",
                file=sys.stderr,
            )
            return 1
        TARGET.write_text(content, encoding="utf-8")
        print(f"wrote {TARGET}", file=sys.stderr)
        print(
            "\nDemo account password:      "
            + values["SEED_DEFAULT_PASSWORD"]
            + "\nDemo signing passphrase:    "
            + values["SEED_SIGNING_PASSPHRASE"]
            + "\n\nBoth are also recorded in .env. Run scripts/seed.py next.",
            file=sys.stderr,
        )
        return 0

    print(content, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
