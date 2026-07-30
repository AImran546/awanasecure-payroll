#!/usr/bin/env python
"""Register every existing approval public key with the decryption service.

The Finance Decryption Service refuses a signature it cannot attribute to a
named signer, so each signer's public key has to be registered with it. That
happens automatically when a user creates or rotates their key through the API.

This script covers the two cases where it cannot:

  * keys that already existed before the registry was introduced;
  * a rebuilt decryption-service database, where the registry is empty but the
    application database still holds every public key.

It reads public keys only. No wrapped private key, no passphrase and no
password is read or transmitted.

    python scripts/register_signers.py            # register anything missing
    python scripts/register_signers.py --dry-run  # report, change nothing
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for path in (str(ROOT / "services" / "api"), str(ROOT / "services" / "common")):
    if path not in sys.path:
        sys.path.insert(0, path)

try:
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env", override=False)
except ImportError:  # pragma: no cover
    pass

import requests  # noqa: E402
from sqlalchemy import create_engine, select  # noqa: E402
from sqlalchemy.orm import Session, joinedload  # noqa: E402

from app.models import AppUser  # noqa: E402
from awana_common import signing  # noqa: E402


def require(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise SystemExit(f"{name} is not set.")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--decryption-url",
        default=os.environ.get("DECRYPTION_SERVICE_URL", "http://127.0.0.1:8003"),
    )
    args = parser.parse_args()

    database_url = require("DATABASE_URL")
    service_token = require("SERVICE_TOKEN")
    base = args.decryption_url.rstrip("/")

    engine = create_engine(database_url, future=True)
    registered = skipped = failed = 0
    try:
        with Session(engine) as session:
            users = (
                session.execute(
                    select(AppUser)
                    .options(joinedload(AppUser.role))
                    .where(AppUser.signing_public_key.isnot(None))
                    .order_by(AppUser.id)
                )
                .unique()
                .scalars()
                .all()
            )

            if not users:
                print("no approval keys found; nothing to register")
                return 0

            for user in users:
                fingerprint = signing.public_key_fingerprint(user.signing_public_key)
                label = f"{user.username} ({user.role.code}) {fingerprint}"
                if args.dry_run:
                    print(f"  would register {label}")
                    skipped += 1
                    continue

                response = requests.post(
                    f"{base}/v1/signers",
                    json={
                        "signer_user_id": user.id,
                        "username": user.username,
                        "role_code": user.role.code,
                        "public_key_b64": signing.b64(user.signing_public_key),
                        "note": "backfill from the application database",
                    },
                    headers={"X-Service-Token": service_token},
                    timeout=60,
                )
                if response.status_code == 200:
                    rotated = response.json().get("rotated")
                    print(f"  registered {label}{' (replaced a previous key)' if rotated else ''}")
                    registered += 1
                else:
                    print(f"  FAILED {label}: {response.status_code} {response.text[:160]}")
                    failed += 1
    finally:
        engine.dispose()

    print(
        f"\nregistered {registered}, reported {skipped}, failed {failed}"
        if args.dry_run or failed
        else f"\nregistered {registered} signer key(s)"
    )
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
