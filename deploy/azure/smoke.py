#!/usr/bin/env python
"""A real payroll run against the deployed system.

Driven by the same headless client the local suite uses, so this is not a
health check dressed up as a test: it encrypts with CKKS in-process exactly as
the browser does, submits ciphertext over HTTPS, and the deployed HE engine and
Finance Decryption Service do the rest across genuine service boundaries.

    python deploy/azure/smoke.py https://<frontend-fqdn>

Requires SEED_DEFAULT_PASSWORD and SEED_SIGNING_PASSPHRASE in the environment
(verify.sh sources them from deploy/azure/.secrets.env).
"""

from __future__ import annotations

import base64
import copy
import os
import sys
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for path in (str(ROOT), str(ROOT / "services" / "common")):
    if path not in sys.path:
        sys.path.insert(0, path)


def main() -> int:
    base = (sys.argv[1] if len(sys.argv) > 1 else os.environ.get("API_URL", "")).rstrip("/")
    if not base:
        print("usage: smoke.py https://<frontend-fqdn>", file=sys.stderr)
        return 2
    os.environ["API_URL"] = base

    from awana_common.canonical import money_str
    from awana_common.payroll import tolerance_for
    from tests.harness import walkthrough
    from tests.harness.client import ApiError
    from tests.harness.walkthrough import Session

    failures: list[str] = []

    def check(label: str, condition: bool, detail: str = "") -> None:
        if condition:
            print(f"     ok   {label}")
        else:
            failures.append(label)
            print(f"     FAIL {label} {detail}")

    print(f"\n   target: {base}")

    # Check what the browser is actually served, before testing the API the
    # browser is supposed to call. An earlier deployment passed every API check
    # while being completely unusable: the bundle had http://127.0.0.1:8001
    # baked in, so a visitor's browser tried to reach port 8001 on their own
    # machine. Testing the API directly cannot see that.
    import re
    import urllib.request

    try:
        with urllib.request.urlopen(f"{base}/", timeout=60) as response:
            index = response.read().decode("utf-8", "replace")
        assets = re.findall(r'src="(/assets/[^"]+\.js)"', index)
        injected: list[str] = []
        for asset in assets:
            with urllib.request.urlopen(f"{base}{asset}", timeout=120) as response:
                body = response.read().decode("utf-8", "replace")
            # Vite replaces import.meta.env.VITE_API_BASE_URL with a string
            # literal at build time, and api.ts immediately calls .trim() on it.
            # Match that literal specifically: the file also contains the
            # localhost default as unreachable fallback code, and flagging that
            # would be a false positive.
            injected += [
                value
                for value in re.findall(r'"([^"]*)"\.trim\(\)', body)
                if re.match(r"https?://", value)
            ]
        check(
            "the bundle was built for same-origin",
            not injected,
            f"API base baked in as {injected} -- the browser would call that host, "
            "not the origin it was served from",
        )
        check("the page ships at least one script bundle", bool(assets), str(assets))
    except Exception as error:  # noqa: BLE001
        check("the served bundle could be inspected", False, str(error))

    session = Session.open()
    try:
        # ---- the full workflow ------------------------------------------
        year, month = walkthrough.allocate_period(session.hr_maker, start_year=2050)
        print(f"   running a 5-employee payroll for {year}-{month:02d}")
        result = walkthrough.run(
            year=year, month=month, employee_count=5, session=session, seed=90210
        )

        check("batch reaches paid", result.batch["status"] == "paid", result.batch["status"])

        actors = result.batch["actors"]
        distinct = {
            actors[role]["user_id"]
            for role in ("hr_maker", "hr_checker", "finance_maker",
                         "finance_checker", "finance_approver")
            if actors.get(role)
        }
        check("five distinct approvers", len(distinct) == 5, str(sorted(distinct)))

        # ---- genuine HE, not a local shortcut ---------------------------
        # The batch carries one record per homomorphic run, most recent last.
        records = result.batch.get("computation") or []
        if isinstance(records, dict):
            records = [records]
        computation = records[-1] if records else {}
        check(
            "homomorphic evaluation ran server-side",
            bool(computation) and float(computation.get("total_ms") or 0) > 0,
            str(computation)[:120],
        )
        check(
            "the HE engine was Microsoft SEAL",
            "seal" in str(computation.get("engine", "")).lower(),
            str(computation.get("engine")),
        )
        operations = computation.get("operations") or {}
        check(
            "the circuit did ciphertext-only arithmetic",
            int(operations.get("scalar_multiplications") or 0) > 0
            and int(operations.get("rotations") or 0) > 0
            and int(operations.get("ciphertext_additions") or 0) > 0,
            str(operations),
        )

        reconciliation = result.decryption.get("reconciliation") or {}
        check("reconciled at the decryption boundary", reconciliation.get("matched") is True)
        delta = Decimal(str(reconciliation.get("difference") or "0"))
        check(
            "CKKS aggregate error within NFR5",
            delta < Decimal("0.005"),
            f"delta={delta}",
        )
        # An earlier version asserted the delta was strictly non-zero, on the
        # theory that exact zero would mean plaintext arithmetic had crept in.
        # That is a bad proxy: the reconciliation reports the delta to six
        # decimals, and a five-employee batch can legitimately round to
        # 0.000000. What actually distinguishes homomorphic evaluation from a
        # plaintext shortcut is that an encrypted aggregate exists at all and
        # that a real circuit was executed over it.
        check(
            "an encrypted aggregate was produced",
            result.batch.get("has_encrypted_aggregate") is True,
            str(result.batch.get("has_encrypted_aggregate")),
        )
        check(
            "the reconciliation compared a decrypted value",
            reconciliation.get("difference") is not None,
            str(reconciliation)[:120],
        )

        # ---- payslips correct after rounding ----------------------------
        expected = {row.employee_id: row for row in result.calculations}
        slips = result.payslips.get("payslips", [])
        check("a payslip per employee", len(slips) == len(expected))
        worst = 0.0
        exact = True
        for slip in slips:
            baseline = expected[int(slip["employee_id"])]
            actual = Decimal(str(slip["totals"]["net_pay"]))
            worst = max(worst, abs(float(actual) - float(baseline.net_pay)))
            if actual.quantize(Decimal("0.01")) != baseline.net_pay:
                exact = False
        check("every payslip exact after rounding", exact, f"worst={worst:.8f}")
        check("within the per-employee tolerance", worst <= tolerance_for(Decimal("1")) or worst < 0.005)

        # ---- payment ----------------------------------------------------
        payment = result.release.get("payment") or result.release
        reference = payment.get("payment_reference") or payment.get("reference") or ""
        check("immutable bank reference issued", reference.startswith("MYBK-"), reference)

        # ---- idempotent replay ------------------------------------------
        again = session.finance_approver.post(
            f"/api/v1/finance/batches/{result.batch['batch_uid']}/release", {}
        )
        repeat = again.get("payment") or again
        repeat_reference = repeat.get("payment_reference") or repeat.get("reference") or ""
        check("replayed release is idempotent", repeat_reference == reference, repeat_reference)

        # ---- a signed batch cannot be re-signed --------------------------
        try:
            session.hr_checker.post(
                f"/api/v1/payroll/batches/{result.batch['batch_uid']}/sign",
                {"lines": [], "signature_b64": "x"},
            )
            check("paid batch refuses a second signature", False, "it was accepted")
        except ApiError as error:
            check(
                "paid batch refuses a second signature",
                error.status in (409, 422),
                f"status={error.status}",
            )

        # ---- inflated control total -------------------------------------
        # Re-approving with a larger control total must not produce a payment.
        try:
            session.finance_approver.post(
                f"/api/v1/finance/batches/{result.batch['batch_uid']}/decrypt",
                {"step_up_nonce": "not-a-real-nonce",
                 "signed_control_total": money_str(result.control_total * Decimal("10"))},
            )
            check("inflated-total replay refused", False, "it was accepted")
        except ApiError as error:
            check(
                "inflated-total replay refused",
                error.status in (400, 403, 409, 422),
                f"status={error.status} code={error.code}",
            )

        # ---- audit chain -------------------------------------------------
        admin = walkthrough.sign_in("system_administrator")
        try:
            chain = admin.get("/api/v1/admin/audit/verify")
            check("audit chain verifies", chain.get("valid") is True, str(chain)[:160])
            check("audit chain is non-trivial", int(chain.get("checked", 0)) > 10)
        finally:
            admin.logout()

        # ---- Finance never sees a salary --------------------------------
        review = result.review
        flat = str(review)
        leaked = [
            str(slip["totals"]["net_pay"])
            for slip in slips
            if str(slip["totals"]["net_pay"]) != result.batch["signed_control_total"]
            and f'"{slip["totals"]["net_pay"]}"' in flat
        ]
        check("Finance review exposes no individual salary", not leaked, str(leaked[:3]))

    except Exception as error:  # noqa: BLE001 - reported, then re-raised as a failure
        failures.append(f"exception: {type(error).__name__}: {error}")
        print(f"     FAIL unhandled {type(error).__name__}: {error}")
    finally:
        session.close()

    print()
    if failures:
        print(f"   {len(failures)} check(s) failed")
        return 1
    print("   all deployment checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
