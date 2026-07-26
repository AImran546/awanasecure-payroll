#!/usr/bin/env python
"""Probe the host for the dependencies this prototype needs and record the result.

Run this before opening a bug about a "missing" capability. It produces
docs/evidence/environment-report.{json,md} containing the exact commands used
and their real output, so a claim like "TenSEAL cannot be installed here" is
reproducible rather than asserted.

    python scripts/environment_report.py
"""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "docs" / "evidence"


def run(argv: list[str], timeout: int = 120) -> dict[str, object]:
    if shutil.which(argv[0]) is None and not Path(argv[0]).exists():
        return {
            "command": " ".join(argv),
            "available": False,
            "returncode": None,
            "output": f"{argv[0]} is not on PATH",
        }
    try:
        completed = subprocess.run(  # noqa: S603 - fixed argv
            argv, capture_output=True, timeout=timeout
        )
        raw = completed.stdout + completed.stderr
        # wsl.exe emits UTF-16LE; decoding it as UTF-8 leaves interleaved NULs.
        if raw.count(b"\x00") > len(raw) // 4:
            text_output = raw.decode("utf-16-le", errors="replace")
        else:
            text_output = raw.decode("utf-8", errors="replace")
        output = text_output.replace("\x00", "").strip()
        return {
            "command": " ".join(argv),
            "available": True,
            "returncode": completed.returncode,
            "output": output[:4000],
        }
    except subprocess.TimeoutExpired:
        return {
            "command": " ".join(argv),
            "available": True,
            "returncode": None,
            "output": f"timed out after {timeout}s",
        }
    except OSError as exc:
        return {
            "command": " ".join(argv),
            "available": False,
            "returncode": None,
            "output": str(exc),
        }


def probe() -> dict[str, object]:
    checks: dict[str, object] = {
        "generated_at": datetime.now(tz=timezone.utc).isoformat(),
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "python": sys.version,
        },
        "probes": {},
    }
    p = checks["probes"]
    assert isinstance(p, dict)

    p["node"] = run(["node", "--version"])
    p["npm"] = run(["npm", "--version"], timeout=180)
    p["python"] = run([sys.executable, "--version"])
    p["git"] = run(["git", "--version"])
    p["docker_cli"] = run(["docker", "--version"])
    p["docker_compose"] = run(["docker", "compose", "version"])
    p["docker_daemon"] = run(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=60)
    p["wsl_status"] = run(["wsl", "--status"], timeout=60)
    # --status only reports configuration. Actually booting a distribution is
    # what proves whether the hypervisor is available.
    p["wsl_boot"] = run(["wsl", "-e", "uname", "-a"], timeout=180)
    p["postgres_local"] = run(["psql", "--version"])
    p["postgres_binaries_wheel"] = run(
        [sys.executable, "-m", "pip", "index", "versions", "postgresql-binaries"],
        timeout=180,
    )

    # TenSEAL: prove both that the host platform has no wheel and that a Linux
    # wheel does exist, so the gap is platform support and not a typo.
    p["tenseal_host_wheel"] = run(
        [sys.executable, "-m", "pip", "index", "versions", "tenseal"], timeout=180
    )
    p["tenseal_linux_wheel"] = run(
        [
            sys.executable, "-m", "pip", "download", "tenseal",
            "--no-deps", "--only-binary=:all:",
            "--platform", "manylinux_2_17_x86_64",
            "--python-version", "3.10",
            "-d", str(OUT_DIR / ".tenseal-probe"),
        ],
        timeout=600,
    )
    p["tenseal_import"] = run(
        [sys.executable, "-c", "import tenseal; print(tenseal.__version__)"]
    )
    p["node_seal_present"] = run(
        [
            "node", "-e",
            "import('node-seal').then(()=>console.log('node-seal import ok'))"
            ".catch(e=>{console.log('node-seal import failed: '+e.message);process.exit(1)})",
        ],
        timeout=180,
    )
    return checks


def summarise(report: dict[str, object]) -> dict[str, bool]:
    probes = report["probes"]
    assert isinstance(probes, dict)

    def ok(name: str) -> bool:
        entry = probes.get(name, {})
        return bool(entry.get("available")) and entry.get("returncode") == 0

    return {
        "node": ok("node"),
        "python": ok("python"),
        "docker_daemon": ok("docker_daemon"),
        "wsl_linux_vm": ok("wsl_boot"),
        "tenseal_importable": ok("tenseal_import"),
        "tenseal_linux_wheel_exists": ok("tenseal_linux_wheel"),
        "node_seal_usable": ok("node_seal_present"),
        "local_postgres_binary": ok("postgres_local"),
    }


def render_markdown(report: dict[str, object], summary: dict[str, bool]) -> str:
    platform_info = report["platform"]
    assert isinstance(platform_info, dict)
    probes = report["probes"]
    assert isinstance(probes, dict)

    lines = [
        "# Environment capability report",
        "",
        "Generated by `python scripts/environment_report.py`. Every block below is",
        "real output from the command shown, captured on the machine that ran it.",
        "",
        f"- generated: `{report['generated_at']}`",
        f"- platform: `{platform_info['system']} {platform_info['release']} "
        f"({platform_info['machine']})`",
        f"- python: `{str(platform_info['python']).splitlines()[0]}`",
        "",
        "## Summary",
        "",
        "| capability | available |",
        "| --- | --- |",
    ]
    for key, value in summary.items():
        lines.append(f"| `{key}` | {'yes' if value else 'NO'} |")

    lines += ["", "## Raw probes", ""]
    for name, entry in probes.items():
        assert isinstance(entry, dict)
        lines += [
            f"### `{name}`",
            "",
            f"```console",
            f"$ {entry['command']}",
            str(entry["output"]) or "(no output)",
            "```",
            f"exit status: `{entry['returncode']}`",
            "",
        ]
    return "\n".join(lines) + "\n"


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    report = probe()
    summary = summarise(report)
    report["summary"] = summary

    (OUT_DIR / "environment-report.json").write_text(
        json.dumps(report, indent=2), encoding="utf-8"
    )
    (OUT_DIR / "environment-report.md").write_text(
        render_markdown(report, summary), encoding="utf-8"
    )
    shutil.rmtree(OUT_DIR / ".tenseal-probe", ignore_errors=True)

    print("Environment capability summary:")
    for key, value in summary.items():
        print(f"  {'yes' if value else 'NO ':<4} {key}")
    print(f"\nWritten to {OUT_DIR / 'environment-report.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
