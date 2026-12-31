#!/usr/bin/env python
"""Run the whole AwanaSecure stack natively, without Docker.

Docker Compose remains the documented primary path. This runner exists for
machines where the Docker Linux engine cannot start (it needs hardware
virtualisation), and it is the path this prototype was verified on.

The environment handed to each child process is the trust boundary in code:

  * BANK_KEK        -> decryption-service ONLY. Nothing else can unseal the
                       CKKS secret key at rest.
  * DATABASE_URL    -> api ONLY. The HE engine has no database at all.
  * BANK_DATABASE_URL -> decryption-service ONLY.

    python scripts/dev.py up             # start everything, wait for health
    python scripts/dev.py up --no-frontend
    python scripts/dev.py status
    python scripts/dev.py down
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOGS = ROOT / "logs"
PID_FILE = ROOT / ".localdb" / "dev-pids.json"
IS_WINDOWS = platform.system() == "Windows"

try:
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env", override=False)
except ImportError:  # pragma: no cover
    pass


def python_executable() -> str:
    venv = ROOT / (".venv/Scripts/python.exe" if IS_WINDOWS else ".venv/bin/python")
    return str(venv) if venv.exists() else sys.executable


@dataclass
class ServiceSpec:
    name: str
    cwd: Path
    argv: list[str]
    health_url: str | None
    #: Only these keys are added on top of a deliberately minimal base env.
    env: dict[str, str] = field(default_factory=dict)
    start_timeout: int = 120


def base_env() -> dict[str, str]:
    """Everything a service may see before per-service secrets are added."""
    keep = {
        "PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE",
        "COMSPEC", "PATHEXT", "LANG", "LC_ALL", "SSL_CERT_FILE",
        "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS", "APPDATA",
        "LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMDATA",
        "USERNAME", "COMPUTERNAME", "SESSIONNAME", "HOMEDRIVE", "HOMEPATH",
    }
    env = {k: v for k, v in os.environ.items() if k.upper() in keep}
    env.update(
        {
            "PYTHONUNBUFFERED": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "APP_ENV": os.environ.get("APP_ENV", "development"),
            "SERVICE_TOKEN": os.environ.get("SERVICE_TOKEN", ""),
            "HE_ENGINE_URL": os.environ.get("HE_ENGINE_URL", "http://127.0.0.1:8002"),
            "DECRYPTION_SERVICE_URL": os.environ.get(
                "DECRYPTION_SERVICE_URL", "http://127.0.0.1:8003"
            ),
            "BANK_SIM_URL": os.environ.get("BANK_SIM_URL", "http://127.0.0.1:8004"),
        }
    )
    return env


def build_specs(include_frontend: bool) -> list[ServiceSpec]:
    py = python_executable()
    common = str(ROOT / "services" / "common")

    specs = [
        ServiceSpec(
            name="bank-sim",
            cwd=ROOT / "services" / "bank-sim",
            argv=[py, "wsgi.py"],
            health_url="http://127.0.0.1:8004/health",
            env={
                "PYTHONPATH": os.pathsep.join([str(ROOT / "services" / "bank-sim"), common]),
                "BANK_ADMIN_TOKEN": os.environ.get("BANK_ADMIN_TOKEN", ""),
                "BANK_CHANNEL_TOKEN": os.environ.get("BANK_CHANNEL_TOKEN", ""),
                "BANK_NAME": os.environ.get("BANK_NAME", "Bank Simulasi Malaysia"),
                "BANK_CODE": os.environ.get("BANK_CODE", "MYBK"),
                "BANK_SIM_PORT": "8004",
            },
        ),
        ServiceSpec(
            name="decryption-service",
            cwd=ROOT / "services" / "decryption-service",
            argv=[py, "wsgi.py"],
            health_url="http://127.0.0.1:8003/health",
            start_timeout=240,
            env={
                "PYTHONPATH": os.pathsep.join(
                    [str(ROOT / "services" / "decryption-service"), common]
                ),
                # The only process that ever sees the key-encryption key.
                "BANK_KEK": os.environ.get("BANK_KEK", ""),
                "BANK_SIM_TOKEN": os.environ.get("BANK_CHANNEL_TOKEN", ""),
                "DATABASE_URL": os.environ.get("BANK_DATABASE_URL", ""),
                "DECRYPTION_SERVICE_PORT": "8003",
                "SEALBRIDGE_WORKER": str(
                    ROOT / "services" / "sealbridge" / "src" / "worker.mjs"
                ),
            },
        ),
        ServiceSpec(
            name="he-engine",
            cwd=ROOT / "services" / "he-engine",
            argv=[py, "wsgi.py"],
            health_url="http://127.0.0.1:8002/health",
            start_timeout=240,
            env={
                "PYTHONPATH": os.pathsep.join(
                    [str(ROOT / "services" / "he-engine"), common]
                ),
                "HE_BACKEND": os.environ.get("HE_BACKEND", "seal"),
                "HE_ENGINE_PORT": "8002",
                "SEALBRIDGE_WORKER": str(
                    ROOT / "services" / "sealbridge" / "src" / "worker.mjs"
                ),
                # Deliberately no BANK_KEK and no DATABASE_URL.
            },
        ),
        ServiceSpec(
            name="api",
            cwd=ROOT / "services" / "api",
            argv=[py, "wsgi.py"],
            health_url="http://127.0.0.1:8001/health",
            env={
                "PYTHONPATH": os.pathsep.join([str(ROOT / "services" / "api"), common]),
                "DATABASE_URL": os.environ.get("DATABASE_URL", ""),
                "JWT_SECRET_KEY": os.environ.get("JWT_SECRET_KEY", ""),
                "FIELD_ENCRYPTION_KEY": os.environ.get("FIELD_ENCRYPTION_KEY", ""),
                "CORS_ORIGINS": os.environ.get(
                    "CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
                ),
                "COOKIE_SECURE": os.environ.get("COOKIE_SECURE", "0"),
                "API_HOST": "127.0.0.1",
                "API_PORT": "8001",
                # Deliberately no BANK_KEK.
            },
        ),
    ]

    if include_frontend:
        npm = shutil.which("npm") or ("npm.cmd" if IS_WINDOWS else "npm")
        specs.append(
            ServiceSpec(
                name="frontend",
                cwd=ROOT / "frontend",
                argv=[npm, "run", "dev", "--", "--host", "127.0.0.1", "--port", "5173"],
                health_url="http://127.0.0.1:5173/",
                env={
                    "VITE_API_BASE_URL": os.environ.get(
                        "VITE_API_BASE_URL", "http://127.0.0.1:8001"
                    ),
                },
            )
        )
    return specs


def wait_for(url: str, timeout: int, process: subprocess.Popen | None = None) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if process is not None and process.poll() is not None:
            return False
        try:
            with urllib.request.urlopen(url, timeout=5) as response:
                if response.status < 500:
                    return True
        except (urllib.error.URLError, ConnectionError, OSError):
            pass
        time.sleep(1)
    return False


def start_all(include_frontend: bool) -> int:
    LOGS.mkdir(exist_ok=True)
    PID_FILE.parent.mkdir(parents=True, exist_ok=True)
    specs = build_specs(include_frontend)
    running: dict[str, int] = {}
    processes: list[tuple[ServiceSpec, subprocess.Popen]] = []

    for spec in specs:
        if not spec.cwd.exists():
            print(f"  ! {spec.name}: {spec.cwd} does not exist, skipping")
            continue
        log_path = LOGS / f"{spec.name}.log"
        handle = log_path.open("w", encoding="utf-8")
        env = {**base_env(), **spec.env}
        print(f"  starting {spec.name} ...")
        process = subprocess.Popen(  # noqa: S603 - argv built from our own paths
            spec.argv,
            cwd=str(spec.cwd),
            env=env,
            stdout=handle,
            stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if IS_WINDOWS else 0,
            # On Linux and WSL2 `down` signals the whole process group. Without a
            # session of its own, a service shares the group of the shell that
            # ran `up`, and stopping it would take that shell down as well.
            start_new_session=not IS_WINDOWS,
        )
        processes.append((spec, process))
        running[spec.name] = process.pid

        if spec.health_url:
            if wait_for(spec.health_url, spec.start_timeout, process):
                print(f"  ok       {spec.name} -> {spec.health_url}")
            else:
                print(f"  FAILED   {spec.name}; last 25 log lines:")
                handle.flush()
                for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-25:]:
                    print(f"      {line}")
                PID_FILE.write_text(json.dumps(running, indent=2), encoding="utf-8")
                return 1

    PID_FILE.write_text(json.dumps(running, indent=2), encoding="utf-8")
    print("\nStack is up:")
    print("  frontend            http://127.0.0.1:5173")
    print("  application API     http://127.0.0.1:8001")
    print("  HE processing       http://127.0.0.1:8002   (no secret key)")
    print("  decryption service  http://127.0.0.1:8003   (SOLE secret-key holder)")
    print("  external bank       http://127.0.0.1:8004   (outside the trust boundary)")
    print(f"\nLogs in {LOGS}. Stop with: python scripts/dev.py down")
    return 0


def stop_all() -> int:
    if not PID_FILE.exists():
        print("no recorded processes")
        return 0
    pids = json.loads(PID_FILE.read_text(encoding="utf-8"))
    for name, pid in pids.items():
        try:
            if IS_WINDOWS:
                subprocess.run(  # noqa: S603
                    ["taskkill", "/PID", str(pid), "/T", "/F"],
                    capture_output=True,
                    check=False,
                )
            else:
                os.killpg(os.getpgid(pid), signal.SIGTERM)
            print(f"  stopped {name} (pid {pid})")
        except (ProcessLookupError, PermissionError, OSError) as exc:
            print(f"  {name} (pid {pid}) was not running: {exc}")
    PID_FILE.unlink(missing_ok=True)
    return 0


def status() -> int:
    checks = {
        "api": "http://127.0.0.1:8001/health",
        "he-engine": "http://127.0.0.1:8002/health",
        "decryption-service": "http://127.0.0.1:8003/health",
        "bank-sim": "http://127.0.0.1:8004/health",
        "frontend": "http://127.0.0.1:5173/",
    }
    worst = 0
    for name, url in checks.items():
        ok = wait_for(url, 2)
        print(f"  {'up  ' if ok else 'down'}  {name:<20} {url}")
        if not ok and name != "frontend":
            worst = 1
    return worst


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["up", "down", "status"])
    parser.add_argument("--no-frontend", action="store_true")
    args = parser.parse_args()

    if args.command == "up":
        return start_all(include_frontend=not args.no_frontend)
    if args.command == "down":
        return stop_all()
    return status()


if __name__ == "__main__":
    raise SystemExit(main())
