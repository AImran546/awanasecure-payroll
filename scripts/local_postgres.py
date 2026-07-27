#!/usr/bin/env python
"""Provision a project-local PostgreSQL instance without Docker or admin rights.

Docker Compose is the primary path (see docker-compose.yml). This script exists
because Docker Desktop and WSL2 both need hardware virtualisation, which is not
available on every machine a final-year project has to run on -- including the
one this prototype was verified on. It downloads the official PostgreSQL Windows
or Linux binaries via the `postgresql-binaries` wheel, runs initdb into
`.localdb/`, and starts a server on a non-default port so it cannot collide with
an existing installation.

    python scripts/local_postgres.py init      # download, initdb, create databases
    python scripts/local_postgres.py start
    python scripts/local_postgres.py status
    python scripts/local_postgres.py stop
    python scripts/local_postgres.py destroy   # stop and delete .localdb/

The credentials it creates are development-only and are written to
`.localdb/connection.json` so scripts/dev.py can pick them up.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCAL_DB = ROOT / ".localdb"
DATA_DIR = LOCAL_DB / "data"
BIN_ROOT = LOCAL_DB / "postgres"
CONNECTION_FILE = LOCAL_DB / "connection.json"
LOG_FILE = LOCAL_DB / "postgres.log"

DEFAULT_PORT = int(os.environ.get("LOCAL_PG_PORT", "55432"))
DEFAULT_USER = "postgres"
DEFAULT_PASSWORD = os.environ.get("LOCAL_PG_PASSWORD", "awana_dev_pw")
DATABASES = ("awana_payroll", "awana_bank", "awana_payroll_test")
PG_WHEEL = "postgresql-binaries==17.10.0"


def _bin(name: str) -> Path:
    suffix = ".exe" if platform.system() == "Windows" else ""
    matches = sorted(BIN_ROOT.glob(f"*/bin/{name}{suffix}"))
    if not matches:
        raise SystemExit(
            f"{name} not found under {BIN_ROOT}. Run `python scripts/local_postgres.py init` first."
        )
    return matches[0]


def _run(argv: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - fixed argv built from our own paths
        argv, text=True, capture_output=True, **kwargs
    )


def _run_detached(argv: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    """Runs a command that leaves a long-lived child behind.

    `pg_ctl start` returns immediately but the postgres server it spawns
    inherits whatever stdout and stderr handles pg_ctl was given. Capturing
    them means waiting for EOF on a pipe the server holds open for its entire
    life, so subprocess.run never returns -- the command looks hung when the
    database is in fact up and serving. The server already writes everything to
    the file passed with -l, so discarding these handles loses nothing.
    """
    return subprocess.run(  # noqa: S603 - fixed argv built from our own paths
        argv,
        text=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        **kwargs,
    )


def download_binaries() -> None:
    if list(BIN_ROOT.glob("*/bin/*")):
        print(f"postgres binaries already present in {BIN_ROOT}", flush=True)
        return
    staging = LOCAL_DB / "wheel"
    staging.mkdir(parents=True, exist_ok=True)
    print(f"downloading {PG_WHEEL} ...", flush=True)
    result = _run(
        [sys.executable, "-m", "pip", "download", PG_WHEEL, "--no-deps", "-d", str(staging)]
    )
    if result.returncode != 0:
        raise SystemExit(
            "Could not download the PostgreSQL binaries.\n"
            f"{result.stdout}\n{result.stderr}\n\n"
            "Install PostgreSQL 15+ yourself and set DATABASE_URL instead."
        )
    wheels = list(staging.glob("postgresql_binaries-*.whl"))
    if not wheels:
        raise SystemExit("The download produced no wheel.")

    extract = LOCAL_DB / "wheelsrc"
    shutil.rmtree(extract, ignore_errors=True)
    result = _run(
        [sys.executable, "-m", "pip", "install", "--no-deps", "--target", str(extract), str(wheels[0])]
    )
    if result.returncode != 0:
        raise SystemExit(f"Could not unpack the wheel.\n{result.stderr}")

    archives = list((extract / "postgresql_binaries").glob("postgresql-*.tar.gz"))
    if not archives:
        raise SystemExit("The wheel did not contain a PostgreSQL archive.")

    BIN_ROOT.mkdir(parents=True, exist_ok=True)
    print(f"extracting {archives[0].name} ...", flush=True)
    with tarfile.open(archives[0]) as archive:
        archive.extractall(BIN_ROOT, filter="data")
    shutil.rmtree(staging, ignore_errors=True)
    shutil.rmtree(extract, ignore_errors=True)
    print(f"postgres binaries ready in {BIN_ROOT}", flush=True)


def initdb(port: int, password: str) -> None:
    if (DATA_DIR / "PG_VERSION").exists():
        print(f"data directory already initialised at {DATA_DIR}", flush=True)
        return
    DATA_DIR.parent.mkdir(parents=True, exist_ok=True)
    pwfile = LOCAL_DB / "initdb.pw"
    pwfile.write_text(password, encoding="utf-8")
    try:
        print("running initdb (this takes a minute) ...", flush=True)
        result = _run(
            [
                str(_bin("initdb")),
                "-D", str(DATA_DIR),
                "-U", DEFAULT_USER,
                "--auth=scram-sha-256",
                f"--pwfile={pwfile}",
                "-E", "UTF8",
            ]
        )
        if result.returncode != 0:
            raise SystemExit(f"initdb failed:\n{result.stdout}\n{result.stderr}")
    finally:
        pwfile.unlink(missing_ok=True)
    print(f"initialised {DATA_DIR}", flush=True)


def is_running() -> bool:
    if not (DATA_DIR / "PG_VERSION").exists():
        return False
    result = _run([str(_bin("pg_ctl")), "-D", str(DATA_DIR), "status"])
    return result.returncode == 0


def start(port: int) -> None:
    if is_running():
        print("postgres is already running", flush=True)
        return
    result = _run_detached(
        [
            str(_bin("pg_ctl")),
            "-D", str(DATA_DIR),
            "-o", f"-p {port} -c listen_addresses=127.0.0.1",
            "-l", str(LOG_FILE),
            "start",
        ]
    )
    if result.returncode != 0:
        raise SystemExit(
            f"could not start postgres (exit {result.returncode}); see {LOG_FILE}"
        )
    for _ in range(30):
        if is_running():
            print(f"postgres listening on 127.0.0.1:{port}", flush=True)
            return
        time.sleep(1)
    raise SystemExit(f"postgres did not come up; see {LOG_FILE}")


def stop() -> None:
    if not is_running():
        print("postgres is not running", flush=True)
        return
    result = _run([str(_bin("pg_ctl")), "-D", str(DATA_DIR), "-m", "fast", "stop"])
    print(result.stdout.strip() or "stopped", flush=True)


def create_databases(port: int, password: str) -> None:
    env = {**os.environ, "PGPASSWORD": password}
    psql = str(_bin("psql"))
    for name in DATABASES:
        exists = _run(
            [psql, "-h", "127.0.0.1", "-p", str(port), "-U", DEFAULT_USER,
             "-tAc", f"SELECT 1 FROM pg_database WHERE datname='{name}'"],
            env=env,
        )
        if exists.stdout.strip() == "1":
            print(f"database {name} already exists", flush=True)
            continue
        created = _run(
            [psql, "-h", "127.0.0.1", "-p", str(port), "-U", DEFAULT_USER,
             "-c", f'CREATE DATABASE "{name}"'],
            env=env,
        )
        if created.returncode != 0:
            raise SystemExit(f"could not create {name}:\n{created.stderr}")
        print(f"created database {name}", flush=True)


def write_connection(port: int, password: str) -> None:
    payload = {
        "host": "127.0.0.1",
        "port": port,
        "user": DEFAULT_USER,
        "password": password,
        "databases": {
            "application": "awana_payroll",
            "decryption_service": "awana_bank",
            "tests": "awana_payroll_test",
        },
        "urls": {
            "DATABASE_URL": f"postgresql+psycopg://{DEFAULT_USER}:{password}@127.0.0.1:{port}/awana_payroll",
            "BANK_DATABASE_URL": f"postgresql+psycopg://{DEFAULT_USER}:{password}@127.0.0.1:{port}/awana_bank",
            "TEST_DATABASE_URL": f"postgresql+psycopg://{DEFAULT_USER}:{password}@127.0.0.1:{port}/awana_payroll_test",
        },
        "note": "Development only. Both databases share one superuser here; "
                "docker-compose.yml provisions the separate awana_bank role that "
                "the security architecture describes.",
    }
    CONNECTION_FILE.parent.mkdir(parents=True, exist_ok=True)
    CONNECTION_FILE.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"wrote {CONNECTION_FILE}", flush=True)
    for key, value in payload["urls"].items():
        print(f"  {key}={value}", flush=True)


def main() -> int:
    # initdb and the first-run download take minutes; without this the
    # operator sees an empty terminal and assumes it has hung.
    sys.stdout.reconfigure(line_buffering=True)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command", choices=["init", "start", "stop", "status", "destroy", "urls"]
    )
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--password", default=DEFAULT_PASSWORD)
    args = parser.parse_args()

    if args.command == "init":
        download_binaries()
        initdb(args.port, args.password)
        start(args.port)
        create_databases(args.port, args.password)
        write_connection(args.port, args.password)
        print("\nNext: python scripts/generate_secrets.py --write, then scripts/dev.py", flush=True)
    elif args.command == "start":
        start(args.port)
    elif args.command == "stop":
        stop()
    elif args.command == "status":
        print("running" if is_running() else "stopped", flush=True)
    elif args.command == "urls":
        if not CONNECTION_FILE.exists():
            raise SystemExit("run `init` first")
        print(CONNECTION_FILE.read_text(encoding="utf-8"), flush=True)
    elif args.command == "destroy":
        stop()
        shutil.rmtree(LOCAL_DB, ignore_errors=True)
        print(f"removed {LOCAL_DB}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
