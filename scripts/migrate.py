#!/usr/bin/env python
"""Bring both databases up to date.

Two databases, two migration mechanisms, one command:

  * the application database uses Alembic (services/api/migrations);
  * the Finance Decryption Service owns a separate database with a small,
    self-contained SQL schema, deliberately not managed by the application's
    migration tool -- the API has no business being able to migrate the store
    that holds sealed secret key material.

    python scripts/migrate.py            # both
    python scripts/migrate.py --app      # application database only
    python scripts/migrate.py --bank     # decryption-service database only
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
API_DIR = ROOT / "services" / "api"
BANK_MIGRATIONS = ROOT / "services" / "decryption-service" / "migrations"

try:
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env", override=False)
except ImportError:  # pragma: no cover
    pass


def python_executable() -> str:
    venv = ROOT / (
        ".venv/Scripts/python.exe" if os.name == "nt" else ".venv/bin/python"
    )
    return str(venv) if venv.exists() else sys.executable


def require(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise SystemExit(
            f"{name} is not set. Run `python scripts/generate_secrets.py --write` first."
        )
    return value


def migrate_application() -> None:
    url = require("DATABASE_URL")
    print(f"application database -> {url.rsplit('@', 1)[-1]}")
    env = {**os.environ, "DATABASE_URL": url}
    result = subprocess.run(  # noqa: S603
        [python_executable(), "-m", "alembic", "upgrade", "head"],
        cwd=str(API_DIR),
        env=env,
        text=True,
        capture_output=True,
    )
    sys.stdout.write(result.stdout)
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        raise SystemExit("alembic upgrade failed")
    print("  alembic upgrade head: ok")


def migrate_bank() -> None:
    from sqlalchemy import create_engine, text

    url = require("BANK_DATABASE_URL")
    print(f"decryption-service database -> {url.rsplit('@', 1)[-1]}")
    scripts = sorted(BANK_MIGRATIONS.glob("*.sql"))
    if not scripts:
        raise SystemExit(f"no SQL migrations found in {BANK_MIGRATIONS}")

    engine = create_engine(url, future=True)
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE IF NOT EXISTS schema_migration ("
                " filename text PRIMARY KEY,"
                " applied_at timestamptz NOT NULL DEFAULT now())"
            )
        )
        applied = {
            row[0]
            for row in connection.execute(text("SELECT filename FROM schema_migration"))
        }
    for script in scripts:
        if script.name in applied:
            print(f"  {script.name}: already applied")
            continue
        with engine.begin() as connection:
            connection.execute(text(script.read_text(encoding="utf-8")))
            connection.execute(
                text("INSERT INTO schema_migration (filename) VALUES (:name)"),
                {"name": script.name},
            )
        print(f"  {script.name}: applied")
    engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--app", action="store_true")
    parser.add_argument("--bank", action="store_true")
    args = parser.parse_args()

    both = not (args.app or args.bank)
    if both or args.app:
        migrate_application()
    if both or args.bank:
        migrate_bank()
    print("\nmigrations complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
