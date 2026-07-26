#!/usr/bin/env python
"""End-to-end benchmark for 10, 50 and 100 employees.

Drives the real stack: browser-equivalent CKKS encryption, the HTTP API, the HE
evaluation tier, the Finance Decryption Service and the bank simulator. Nothing
is stubbed, so the numbers describe the system a marker would run.

Recorded per size: client encryption time, homomorphic evaluation time,
decryption time, ciphertext size, database storage, maximum absolute error
against the plaintext baseline, and total workflow wall-clock (NFR4, NFR5).

    python bench/run_benchmark.py                  # 10, 50, 100
    python bench/run_benchmark.py --sizes 10
    python bench/run_benchmark.py --repeat 3

Requires the stack to be up (python scripts/dev.py up) and a seeded database.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import sys
import time
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
for path in (str(ROOT), str(ROOT / "services" / "common")):
    if path not in sys.path:
        sys.path.insert(0, path)

try:
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env", override=False)
except ImportError:  # pragma: no cover
    pass

from sqlalchemy import create_engine, text  # noqa: E402

from awana_common.payroll import tolerance_for  # noqa: E402
from tests.harness import walkthrough  # noqa: E402
from tests.harness.walkthrough import Session  # noqa: E402

RESULTS = ROOT / "bench" / "results"
DEFAULT_SIZES = (10, 50, 100)


def storage_for(batch_uid: str) -> dict[str, Any]:
    """Real on-disk cost of one batch's ciphertext."""
    engine = create_engine(os.environ["DATABASE_URL"], future=True)
    try:
        with engine.connect() as connection:
            row = (
                connection.execute(
                    text(
                        """
                        SELECT count(*) AS lines,
                               coalesce(sum(octet_length(packed_components_ct)), 0) AS components,
                               coalesce(sum(octet_length(net_pay_ct)), 0) AS net_pay
                        FROM payroll_line pl
                        JOIN payroll_batch pb ON pb.id = pl.batch_id
                        WHERE pb.batch_uid = :uid
                        """
                    ),
                    {"uid": batch_uid},
                )
                .mappings()
                .one()
            )
            aggregate = connection.execute(
                text(
                    "SELECT coalesce(octet_length(aggregate_total_ct), 0) "
                    "FROM payroll_batch WHERE batch_uid = :uid"
                ),
                {"uid": batch_uid},
            ).scalar_one()
            table_bytes = connection.execute(
                text("SELECT pg_total_relation_size('payroll_line')")
            ).scalar_one()
            computation = (
                connection.execute(
                    text(
                        """
                        SELECT hc.evaluate_ms, hc.aggregate_ms, hc.total_ms,
                               hc.engine, hc.operations
                        FROM he_computation hc
                        JOIN payroll_batch pb ON pb.id = hc.batch_id
                        WHERE pb.batch_uid = :uid
                        ORDER BY hc.id DESC LIMIT 1
                        """
                    ),
                    {"uid": batch_uid},
                )
                .mappings()
                .first()
            )
    finally:
        engine.dispose()

    return {
        "lines": int(row["lines"]),
        "packed_components_bytes": int(row["components"]),
        "net_pay_ciphertext_bytes": int(row["net_pay"]),
        "aggregate_ciphertext_bytes": int(aggregate),
        "payroll_line_table_total_bytes": int(table_bytes),
        "he_engine": (computation or {}).get("engine"),
        "he_evaluate_ms": float((computation or {}).get("evaluate_ms") or 0),
        "he_aggregate_ms": float((computation or {}).get("aggregate_ms") or 0),
        "he_total_ms": float((computation or {}).get("total_ms") or 0),
        "he_operations": (computation or {}).get("operations"),
    }


def accuracy_for(result) -> dict[str, Any]:
    expected = {row.employee_id: row for row in result.calculations}
    errors: list[float] = []
    rounding_mismatches: list[dict[str, str]] = []

    for slip in result.payslips.get("payslips", []):
        baseline = expected.get(int(slip["employee_id"]))
        if baseline is None:
            continue
        actual = Decimal(str(slip["totals"]["net_pay"]))
        errors.append(abs(float(actual) - float(baseline.net_pay)))
        if actual.quantize(Decimal("0.01")) != baseline.net_pay:
            rounding_mismatches.append(
                {
                    "employee_id": str(slip["employee_id"]),
                    "expected": str(baseline.net_pay),
                    "decrypted": str(actual),
                }
            )

    aggregate_delta = result.decryption.get("reconciliation", {}).get("difference")
    return {
        "employees_compared": len(errors),
        "max_absolute_error": max(errors) if errors else 0.0,
        "mean_absolute_error": statistics.fmean(errors) if errors else 0.0,
        "within_one_sen": all(e <= 0.01 for e in errors) if errors else False,
        "within_nfr5_half_sen": all(e < 0.005 for e in errors) if errors else False,
        "relative_tolerance_respected": all(
            e <= tolerance_for(expected[int(s["employee_id"])].net_pay)
            for s, e in zip(result.payslips.get("payslips", []), errors)
        )
        if errors
        else False,
        "aggregate_absolute_error": aggregate_delta,
        "rounding_mismatches": rounding_mismatches,
    }


def run_one(session: Session, size: int) -> dict[str, Any]:
    year, month = walkthrough.allocate_period(session.hr_maker, start_year=2040)
    print(f"\n=== {size} employees, period {year}-{month:02d} ===")
    started = time.perf_counter()
    result = walkthrough.run(
        year=year, month=month, employee_count=size, session=session, seed=7000 + size
    )
    total_ms = (time.perf_counter() - started) * 1000

    storage = storage_for(result.batch["batch_uid"])
    accuracy = accuracy_for(result)
    timings = result.signed.timings
    payment = result.release.get("payment") or result.release

    print(
        f"  encrypt {timings.encrypt_ms:.0f} ms | "
        f"evaluate {storage['he_total_ms']:.0f} ms | "
        f"decrypt {result.decryption.get('_client_elapsed_ms', 0):.0f} ms | "
        f"total {total_ms / 1000:.1f} s | "
        f"max error RM{accuracy['max_absolute_error']:.8f}"
    )

    return {
        "employees": size,
        "period": f"{year}-{month:02d}",
        "batch_uid": result.batch["batch_uid"],
        "timings_ms": {
            "client_encryption": round(timings.encrypt_ms, 3),
            "client_signing": round(timings.sign_ms, 3),
            "sign_submit_roundtrip": round(timings.submit_ms, 3),
            "homomorphic_evaluation": round(storage["he_total_ms"], 3),
            "homomorphic_line_evaluation": round(storage["he_evaluate_ms"], 3),
            "homomorphic_aggregation": round(storage["he_aggregate_ms"], 3),
            "decryption_and_reconciliation": round(
                float(result.decryption.get("_client_elapsed_ms", 0.0)), 3
            ),
            "total_workflow": round(total_ms, 3),
        },
        "ciphertext": {
            "per_employee_bytes": round(storage["packed_components_bytes"] / max(size, 1)),
            "batch_components_bytes": storage["packed_components_bytes"],
            "batch_net_pay_bytes": storage["net_pay_ciphertext_bytes"],
            "aggregate_bytes": storage["aggregate_ciphertext_bytes"],
        },
        "storage": storage,
        "accuracy": accuracy,
        "control_total": str(result.control_total),
        "reconciliation": result.decryption.get("reconciliation", {}),
        "payment_reference": payment.get("payment_reference") or payment.get("reference"),
        "status": result.batch["status"],
    }


def render_markdown(report: dict[str, Any]) -> str:
    host = report["host"]
    ckks = report["ckks"]
    lines = [
        "# AwanaSecure benchmark",
        "",
        f"- generated: `{report['generated_at']}`",
        f"- host: `{host['platform']}`, {host['cpu_count']} logical CPUs, "
        f"Python {host['python']}",
        f"- CKKS: N={ckks['polyModulusDegree']}, chain={ckks['coeffModulusBits']}, "
        f"scale=2^{ckks['scaleBits']}, packing `{ckks['packing']}`",
        f"- engine: `{report.get('engine') or 'Microsoft SEAL via node-seal'}`",
        "",
        "Every figure comes from a complete Maker -> Checker -> Finance ->",
        "Decryption -> Paid run against the live services. Nothing is simulated.",
        "",
        "## Timing (milliseconds)",
        "",
        "| employees | client encryption | HE evaluation | decryption + reconciliation | total workflow |",
        "| ---: | ---: | ---: | ---: | ---: |",
    ]
    for run in report["runs"]:
        t = run["timings_ms"]
        lines.append(
            f"| {run['employees']} | {t['client_encryption']:,.0f} | "
            f"{t['homomorphic_evaluation']:,.0f} | "
            f"{t['decryption_and_reconciliation']:,.0f} | "
            f"{t['total_workflow'] / 1000:,.1f} s |"
        )

    lines += [
        "",
        "## Ciphertext and storage",
        "",
        "| employees | per employee | batch components | net-pay ciphertext | aggregate | payroll_line table |",
        "| ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for run in report["runs"]:
        c = run["ciphertext"]
        s = run["storage"]
        lines.append(
            f"| {run['employees']} | {c['per_employee_bytes'] / 1024:,.1f} KiB | "
            f"{c['batch_components_bytes'] / 1024 / 1024:,.2f} MiB | "
            f"{c['batch_net_pay_bytes'] / 1024 / 1024:,.2f} MiB | "
            f"{c['aggregate_bytes'] / 1024:,.0f} KiB | "
            f"{s['payroll_line_table_total_bytes'] / 1024 / 1024:,.1f} MiB |"
        )

    lines += [
        "",
        "## Accuracy against the plaintext baseline (NFR5)",
        "",
        "Per-employee error is measured on the payslip figure, which the",
        "decryption service has already rounded to the sen -- that is the number",
        "an employee is actually paid. The raw CKKS approximation error, before",
        "any rounding, is visible in the reconciliation delta below; it grows",
        "with batch size because the aggregate is a sum of encrypted values.",
        "",
        "| employees | compared | max absolute error | mean error | within RM0.005 | exact after rounding |",
        "| ---: | ---: | ---: | ---: | :---: | :---: |",
    ]
    for run in report["runs"]:
        a = run["accuracy"]
        lines.append(
            f"| {run['employees']} | {a['employees_compared']} | "
            f"RM{a['max_absolute_error']:.8f} | RM{a['mean_absolute_error']:.8f} | "
            f"{'yes' if a['within_nfr5_half_sen'] else 'NO'} | "
            f"{'yes' if not a['rounding_mismatches'] else 'NO'} |"
        )

    lines += [
        "",
        "## Reconciliation and release",
        "",
        "| employees | batch | signed control total | decrypted total | delta | reconciled | bank reference |",
        "| ---: | --- | ---: | ---: | ---: | :---: | --- |",
    ]
    for run in report["runs"]:
        r = run.get("reconciliation") or {}
        lines.append(
            f"| {run['employees']} | `{run['batch_uid']}` | {run['control_total']} | "
            f"{r.get('decrypted_total', '-')} | {r.get('difference', '-')} | "
            f"{'yes' if r.get('matched') else '-'} | `{run.get('payment_reference', '-')}` |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", type=int, nargs="+", default=list(DEFAULT_SIZES))
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--out", default=None)
    args = parser.parse_args()

    for name in ("DATABASE_URL", "SEED_DEFAULT_PASSWORD", "SEED_SIGNING_PASSPHRASE"):
        if not os.environ.get(name):
            raise SystemExit(
                f"{name} is not set. Run scripts/generate_secrets.py and scripts/seed.py."
            )

    RESULTS.mkdir(parents=True, exist_ok=True)
    session = Session.open()
    runs: list[dict[str, Any]] = []
    try:
        for _ in range(args.repeat):
            for size in args.sizes:
                runs.append(run_one(session, size))
    finally:
        session.close()

    report = {
        "generated_at": datetime.now(tz=timezone.utc).isoformat(),
        "host": {
            "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
            "cpu_count": os.cpu_count(),
            "python": sys.version.split()[0],
        },
        "ckks": {
            "polyModulusDegree": 8192,
            "coeffModulusBits": [60, 40, 40, 60],
            "scaleBits": 40,
            "securityLevel": 128,
            "packing": "ckks-8192-block16-v1",
        },
        "engine": runs[0]["storage"]["he_engine"] if runs else None,
        "runs": runs,
    }

    stamp = datetime.now(tz=timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = Path(args.out) if args.out else RESULTS / f"benchmark-{stamp}"
    base.parent.mkdir(parents=True, exist_ok=True)
    base.with_suffix(".json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    base.with_suffix(".md").write_text(render_markdown(report), encoding="utf-8")

    print(f"\nWrote {base.with_suffix('.json')}")
    print(f"Wrote {base.with_suffix('.md')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
