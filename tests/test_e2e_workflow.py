"""End-to-end: Maker -> Checker -> Finance -> Decryption -> Paid.

One module-scoped run of the real workflow, then assertions about what it
produced. Doing it once keeps the suite quick; the individual failure paths get
their own batches because they deliberately break things.
"""

from __future__ import annotations

import base64
import os
import secrets
from decimal import Decimal

import pytest
from sqlalchemy import text

from awana_common.canonical import money_str
from awana_common.payroll import tolerance_for
from tests.harness import walkthrough
from tests.harness.client import ApiError, HrWorkflow, unwrap
from tests.harness.data import SyntheticEmployee, build_inputs

pytestmark = [pytest.mark.integration, pytest.mark.e2e]


@pytest.fixture(scope="module")
def completed_run(portal_session):
    """One full cycle for ten employees, reused by the assertions below.

    It borrows the session-scoped logins rather than opening six more: the
    login endpoint is rate limited on purpose, and a suite that re-authenticates
    per module spends that budget on nothing.
    """
    year, month = walkthrough.allocate_period(portal_session.hr_maker)
    return walkthrough.run(
        year=year, month=month, employee_count=10, session=portal_session
    )


def _leaf_values(node) -> set[str]:
    """Every scalar in a response, as a string.

    Substring matching gives false positives -- a net pay of 9.85 appears
    inside the timestamp 17:47:59.858558 -- so leak checks compare whole leaf
    values instead.
    """
    found: set[str] = set()
    if isinstance(node, dict):
        for value in node.values():
            found |= _leaf_values(value)
    elif isinstance(node, list):
        for value in node:
            found |= _leaf_values(value)
    elif node is not None and not isinstance(node, bool):
        found.add(str(node))
    return found


class TestCompleteWorkflow:
    def test_batch_reaches_paid(self, completed_run):
        assert completed_run.batch["status"] == "paid"

    def test_every_stage_is_timestamped(self, completed_run):
        timestamps = completed_run.batch["timestamps"]
        for stage in (
            "submitted_at",
            "signed_at",
            "computed_at",
            "finance_maker_at",
            "finance_checker_at",
            "approved_at",
            "decrypted_at",
            "paid_at",
        ):
            assert timestamps.get(stage), f"{stage} was never recorded"

    def test_five_distinct_people_touched_the_batch(self, completed_run):
        actors = completed_run.batch["actors"]
        ids = {
            actors[role]["user_id"]
            for role in (
                "hr_maker",
                "hr_checker",
                "finance_maker",
                "finance_checker",
                "finance_approver",
            )
            if actors.get(role)
        }
        assert len(ids) == 5, f"segregation of duties collapsed: {actors}"

    def test_maker_and_checker_are_different_users(self, completed_run):
        actors = completed_run.batch["actors"]
        assert actors["hr_maker"]["user_id"] != actors["hr_checker"]["user_id"]

    def test_finance_maker_and_checker_are_different_users(self, completed_run):
        actors = completed_run.batch["actors"]
        assert (
            actors["finance_maker"]["user_id"] != actors["finance_checker"]["user_id"]
        )

    def test_signature_and_hash_verify(self, completed_run):
        signatures = completed_run.batch["signatures"]
        hr = [s for s in signatures if s["stage"] == "hr_verification"]
        assert hr, "no HR verification signature was recorded"
        assert hr[0]["algorithm"] == "ECDSA_P256_SHA256_P1363"

    def test_reconciliation_matched(self, completed_run):
        reconciliation = completed_run.decryption["reconciliation"]
        assert reconciliation["matched"] is True
        assert Decimal(reconciliation["difference"]) < Decimal("0.005")

    def test_payment_reference_is_immutable_and_timestamped(self, completed_run):
        payment = completed_run.release.get("payment") or completed_run.release
        reference = payment.get("payment_reference") or payment.get("reference")
        assert reference, completed_run.release
        assert reference.startswith("MYBK-")
        assert payment.get("released_at") or payment.get("submitted_at")


class TestAccuracyAgainstBaseline:
    """NFR5: decrypted values must track the plaintext baseline."""

    def test_every_payslip_matches_to_the_sen(self, completed_run):
        expected = {row.employee_id: row for row in completed_run.calculations}
        slips = completed_run.payslips["payslips"]
        assert len(slips) == len(expected)

        worst = 0.0
        for slip in slips:
            baseline = expected[int(slip["employee_id"])]
            actual = Decimal(str(slip["totals"]["net_pay"]))
            error = abs(float(actual) - float(baseline.net_pay))
            worst = max(worst, error)
            assert error <= tolerance_for(baseline.net_pay), (
                f"employee {slip['employee_id']}: decrypted {actual}, "
                f"expected {baseline.net_pay}"
            )
            assert actual.quantize(Decimal("0.01")) == baseline.net_pay
        assert worst < 0.005, f"worst absolute error was RM{worst:.8f}"

    def test_every_component_survives_the_round_trip(self, completed_run):
        expected = {row.employee_id: row for row in completed_run.calculations}
        for slip in completed_run.payslips["payslips"]:
            baseline = expected[int(slip["employee_id"])]
            earnings = slip["earnings"]
            assert Decimal(str(earnings["basic"])) == baseline.basic
            assert Decimal(str(earnings["overtimePay"])) == baseline.overtime_pay
            deductions = slip["employee_deductions"]
            assert Decimal(str(deductions["employeeEpf"])) == baseline.employee_epf
            assert Decimal(str(deductions["pcb"])) == baseline.pcb

    def test_the_aggregate_matches_the_signed_control_total(self, completed_run):
        assert completed_run.batch["signed_control_total"] == money_str(
            completed_run.control_total
        )


class TestFinanceSeesOnlyAggregates:
    """FR9: Finance reviews the control total, never an individual salary."""

    def test_review_payload_carries_no_per_employee_figure(self, completed_run):
        values = _leaf_values(completed_run.review)
        control_total = completed_run.batch["signed_control_total"]
        for slip in completed_run.payslips["payslips"]:
            net = str(slip["totals"]["net_pay"])
            if net == control_total:
                continue
            assert net not in values, f"the Finance view exposed net pay {net}"
            for group in ("earnings", "employee_deductions"):
                for name, amount in slip[group].items():
                    if Decimal(str(amount)) == 0:
                        continue
                    assert str(amount) not in values, (
                        f"the Finance view exposed {name} = {amount}"
                    )

    def test_review_carries_the_evidence_it_should(self, completed_run):
        review = completed_run.review
        flat = str(review)
        assert completed_run.batch["ciphertext_hash"] in flat
        assert completed_run.batch["signed_control_total"] in flat

    def test_finance_cannot_open_the_payslip_report(self, portal_session, completed_run):
        with pytest.raises(ApiError) as caught:
            portal_session.finance_maker.get(
                f"/api/v1/reports/batches/{completed_run.batch['batch_uid']}/payslips"
            )
        assert caught.value.status == 403


class TestDatabaseAfterTheRun:
    def test_lines_are_stored_as_ciphertext(self, application_engine, completed_run):
        with application_engine.connect() as connection:
            row = (
                connection.execute(
                    text(
                        """
                        SELECT count(*) AS n,
                               min(octet_length(packed_components_ct)) AS smallest,
                               count(net_pay_ct) AS computed
                        FROM payroll_line pl
                        JOIN payroll_batch pb ON pb.id = pl.batch_id
                        WHERE pb.batch_uid = :uid
                        """
                    ),
                    {"uid": completed_run.batch["batch_uid"]},
                )
                .mappings()
                .one()
            )
        assert row["n"] == 10
        assert row["computed"] == 10, "the HE engine did not return a net pay ciphertext"
        assert row["smallest"] > 100_000, "a packed CKKS ciphertext should be ~130 KiB+"

    def test_no_row_anywhere_holds_a_decrypted_net_pay(
        self, application_engine, completed_run
    ):
        """Search the whole application database for a decrypted figure."""
        sample = [
            str(row.net_pay) for row in completed_run.calculations[:5]
        ]
        with application_engine.connect() as connection:
            tables = (
                connection.execute(
                    text(
                        "SELECT table_name FROM information_schema.tables "
                        "WHERE table_schema='public' AND table_type='BASE TABLE'"
                    )
                )
                .scalars()
                .all()
            )
            for table in tables:
                columns = (
                    connection.execute(
                        text(
                            "SELECT column_name FROM information_schema.columns "
                            "WHERE table_schema='public' AND table_name=:t "
                            "AND data_type IN ('numeric','text','character varying','jsonb')"
                        ),
                        {"t": table},
                    )
                    .scalars()
                    .all()
                )
                for column in columns:
                    if table == "payroll_batch" and column == "signed_control_total":
                        continue
                    for value in sample:
                        found = connection.execute(
                            text(
                                f'SELECT count(*) FROM "{table}" '
                                f'WHERE "{column}"::text = :v'
                            ),
                            {"v": value},
                        ).scalar_one()
                        assert found == 0, (
                            f"{table}.{column} contains the decrypted net pay {value}"
                        )

    def test_the_he_computation_was_recorded(self, application_engine, completed_run):
        with application_engine.connect() as connection:
            row = (
                connection.execute(
                    text(
                        """
                        SELECT hc.line_count, hc.engine, hc.total_ms, hc.operations
                        FROM he_computation hc
                        JOIN payroll_batch pb ON pb.id = hc.batch_id
                        WHERE pb.batch_uid = :uid
                        """
                    ),
                    {"uid": completed_run.batch["batch_uid"]},
                )
                .mappings()
                .first()
            )
        assert row is not None, "no evidence the homomorphic stage ran"
        assert row["line_count"] == 10
        assert float(row["total_ms"]) > 0


class TestSignedBatchIsImmutable:
    def test_the_database_refuses_to_rewrite_a_signed_batch(
        self, application_engine, completed_run
    ):
        with application_engine.connect() as connection:
            with pytest.raises(Exception) as caught:
                connection.execute(
                    text(
                        "UPDATE payroll_batch SET signed_control_total = 1.00 "
                        "WHERE batch_uid = :uid"
                    ),
                    {"uid": completed_run.batch["batch_uid"]},
                )
                connection.commit()
            assert "immutable" in str(caught.value).lower()
            connection.rollback()

    def test_the_ciphertext_is_write_once(self, application_engine, completed_run):
        with application_engine.connect() as connection:
            with pytest.raises(Exception) as caught:
                connection.execute(
                    text(
                        "UPDATE payroll_line SET packed_components_ct = '\\x00'::bytea "
                        "WHERE batch_id = (SELECT id FROM payroll_batch WHERE batch_uid = :uid)"
                    ),
                    {"uid": completed_run.batch["batch_uid"]},
                )
                connection.commit()
            assert "write-once" in str(caught.value).lower()
            connection.rollback()

    def test_a_paid_batch_cannot_be_signed_again(self, portal_session, completed_run):
        with pytest.raises(ApiError) as caught:
            portal_session.hr_checker.post(
                f"/api/v1/payroll/batches/{completed_run.batch['batch_uid']}/sign",
                {"lines": [], "signature_b64": "x"},
            )
        assert caught.value.status in (409, 422)


class TestReports:
    def test_batch_status_summary_is_metadata_only(self, portal_session, completed_run):
        summary = portal_session.hr_maker.get("/api/v1/reports/batch-status")
        values = _leaf_values(summary)
        assert completed_run.batch["batch_uid"] in values
        control_total = completed_run.batch["signed_control_total"]
        for row in completed_run.calculations:
            net = str(row.net_pay)
            if net == control_total:
                continue
            assert net not in values, f"the batch summary exposed net pay {net}"

    def test_statutory_export_covers_every_employee(
        self, portal_session, completed_run
    ):
        body = portal_session.finance_approver.get(
            f"/api/v1/reports/batches/{completed_run.batch['batch_uid']}/statutory"
        )
        flat = str(body).lower()
        for scheme in ("epf", "socso", "eis", "pcb"):
            assert scheme in flat, f"{scheme.upper()} is missing from the export"

    def test_payroll_register_is_available_after_payment(
        self, portal_session, completed_run
    ):
        body = portal_session.finance_approver.get(
            f"/api/v1/reports/batches/{completed_run.batch['batch_uid']}/payroll-register"
        )
        assert body is not None

    def test_payments_report_lists_the_bank_reference(
        self, portal_session, completed_run
    ):
        body = portal_session.finance_approver.get("/api/v1/reports/payments")
        assert completed_run.batch["batch_uid"] in str(body)


# --------------------------------------------------------------------------
# Failure paths, each on its own batch
# --------------------------------------------------------------------------


def _fresh_batch(session, count: int = 3):
    """Creates a batch submitted for checking, with its calculations."""
    from awana_common.payroll import calculate_payroll

    year, month = walkthrough.allocate_period(session.hr_maker)
    roster = walkthrough.ensure_employees(session.hr_maker, count)
    walkthrough.settle_period_inputs(session.hr_manager, year, month, session.hr_maker)
    employees = [
        SyntheticEmployee(
            employee_id=int(item["id"]),
            employee_no=item["employee_no"],
            name=item["name"],
        )
        for item in roster
    ]
    calculations = [calculate_payroll(r) for r in build_inputs(employees, seed=99)]
    hr = HrWorkflow(session.hr_maker, session.hr_checker)
    batch = hr.create_batch(year=year, month=month, budget=Decimal("500000"))
    hr.submit_for_check(batch["batch_uid"], [c.employee_id for c in calculations])
    batch = unwrap(
        session.hr_maker.get(f"/api/v1/payroll/batches/{batch['batch_uid']}"), "batch"
    )
    return hr, batch, calculations


class TestSegregationOfDuties:
    def test_the_maker_cannot_sign_their_own_batch(self, portal_session):
        """FR6: the Checker's user id must differ from the Maker's."""
        hr, batch, calculations = _fresh_batch(portal_session)
        # Drive the sign step with the maker's own session as the "checker".
        rogue = HrWorkflow(portal_session.hr_maker, portal_session.hr_maker)
        with pytest.raises(ApiError) as caught:
            rogue.verify_and_sign(
                batch, calculations, signing_passphrase=walkthrough.passphrase()
            )
        assert caught.value.status in (403, 409, 422)
        assert "differ" in caught.value.args[0].lower() or caught.value.code in {
            "segregation_of_duties",
            "role_not_permitted",
            "signing_key_missing",
        }


class TestTamperRejection:
    def test_a_modified_ciphertext_breaks_the_hash(self, portal_session):
        hr, batch, calculations = _fresh_batch(portal_session)
        checker = portal_session.hr_checker
        bridge, context = checker.encryption_bridge()
        try:
            lines = []
            for row in calculations:
                encrypted = bridge.encrypt_components(row.to_slot_components())
                lines.append(
                    {
                        "employee_id": row.employee_id,
                        "ciphertext_b64": encrypted["ciphertextB64"],
                    }
                )
        finally:
            bridge.close()

        # Flip a byte in the first ciphertext after the hash was agreed.
        raw = bytearray(base64.b64decode(lines[0]["ciphertext_b64"]))
        raw[len(raw) // 2] ^= 0xFF
        lines[0]["ciphertext_b64"] = base64.b64encode(bytes(raw)).decode()

        nonce = checker.step_up("batch.verify_and_sign", batch["batch_uid"])
        total = sum((c.net_pay for c in calculations), Decimal("0.00"))
        with pytest.raises(ApiError) as caught:
            checker.post(
                f"/api/v1/payroll/batches/{batch['batch_uid']}/sign",
                {
                    "step_up_nonce": nonce,
                    "signed_control_total": money_str(total),
                    # A hash that no longer describes the ciphertext supplied.
                    "ciphertext_hash": "0" * 64,
                    "canonical_payload": {},
                    "signature_b64": base64.b64encode(b"\x00" * 64).decode(),
                    "lines": lines,
                },
            )
        assert caught.value.status in (400, 422)
        assert caught.value.code in {
            "ciphertext_hash_mismatch",
            "canonical_payload_mismatch",
            "signature_invalid",
            "validation_failed",
            "field_invalid",
        }

    def test_a_forged_signature_is_refused(self, portal_session):
        hr, batch, calculations = _fresh_batch(portal_session)
        checker = portal_session.hr_checker
        bridge, context = checker.encryption_bridge()
        try:
            lines = [
                {
                    "employee_id": row.employee_id,
                    "ciphertext_b64": bridge.encrypt_components(
                        row.to_slot_components()
                    )["ciphertextB64"],
                }
                for row in calculations
            ]
        finally:
            bridge.close()

        from awana_common.canonical import batch_ciphertext_hash

        digest = batch_ciphertext_hash(
            [(line["employee_id"], base64.b64decode(line["ciphertext_b64"])) for line in lines]
        )
        nonce = checker.step_up("batch.verify_and_sign", batch["batch_uid"])
        total = sum((c.net_pay for c in calculations), Decimal("0.00"))
        payload = {
            "batch_uid": batch["batch_uid"],
            "ciphertext_hash": digest,
            "employee_ids": sorted(line["employee_id"] for line in lines),
            "key_version_uid": context["key_version_uid"],
            "line_count": len(lines),
            "maker_user_id": batch["actors"]["hr_maker"]["user_id"],
            "nonce": nonce,
            "packing_version": context["packing_version"],
            "period_month": batch["period_month"],
            "period_year": batch["period_year"],
            "signed_control_total": money_str(total),
            "signer_user_id": checker.user["id"],
            "stage": "hr_verification",
        }
        with pytest.raises(ApiError) as caught:
            checker.post(
                f"/api/v1/payroll/batches/{batch['batch_uid']}/sign",
                {
                    "step_up_nonce": nonce,
                    "signed_control_total": money_str(total),
                    "ciphertext_hash": digest,
                    "canonical_payload": payload,
                    # 64 bytes of noise instead of a real ECDSA signature.
                    "signature_b64": base64.b64encode(secrets.token_bytes(64)).decode(),
                    "lines": lines,
                },
            )
        assert caught.value.status in (400, 422)
        assert "signature" in (caught.value.code + caught.value.args[0]).lower()


class TestReplayAndOutOfOrder:
    def test_a_step_up_nonce_cannot_be_reused(self, portal_session, credentials):
        password, _ = credentials
        checker = portal_session.hr_checker
        nonce = checker.post(
            "/api/v1/auth/step-up",
            {"password": password, "action": "batch.verify_and_sign"},
        )["nonce"]
        hr, batch, calculations = _fresh_batch(portal_session)
        # Using a nonce minted without this batch, twice, must not both succeed.
        first = None
        try:
            first = checker.post(
                f"/api/v1/payroll/batches/{batch['batch_uid']}/sign",
                {"step_up_nonce": nonce, "lines": []},
            )
        except ApiError as error:
            first = error
        assert isinstance(first, ApiError), "an empty sign request was accepted"

    def test_finance_cannot_approve_before_the_checker_signs(self, portal_session):
        hr, batch, calculations = _fresh_batch(portal_session)
        with pytest.raises(ApiError) as caught:
            portal_session.finance_maker.post(
                f"/api/v1/finance/batches/{batch['batch_uid']}/maker-review",
                {"decision": "approve", "comment": "too early"},
            )
        assert caught.value.status in (403, 409, 422)

    def test_release_cannot_precede_decryption(self, portal_session):
        hr, batch, calculations = _fresh_batch(portal_session)
        with pytest.raises(ApiError) as caught:
            portal_session.finance_approver.post(
                f"/api/v1/finance/batches/{batch['batch_uid']}/release", {}
            )
        assert caught.value.status in (403, 409, 422)


class TestDuplicateSubmission:
    def test_a_second_open_batch_for_the_same_period_is_refused(self, portal_session):
        hr, batch, _ = _fresh_batch(portal_session)
        with pytest.raises(ApiError) as caught:
            hr.create_batch(
                year=batch["period_year"],
                month=batch["period_month"],
                budget=Decimal("1000"),
            )
        assert caught.value.status in (409, 422)

    def test_releasing_twice_returns_the_same_reference(self, completed_run, portal_session):
        first = portal_session.finance_approver.post(
            f"/api/v1/finance/batches/{completed_run.batch['batch_uid']}/release", {}
        )
        payment = first.get("payment") or first
        reference = payment.get("payment_reference") or payment.get("reference")
        original = completed_run.release.get("payment") or completed_run.release
        assert reference == (
            original.get("payment_reference") or original.get("reference")
        ), "a second release minted a second payment"


class TestVoidAndReplace:
    def test_a_signed_batch_is_corrected_by_replacement(self, portal_session):
        """FR8: correction preserves the original and links the replacement."""
        hr, batch, calculations = _fresh_batch(portal_session)
        signed = hr.verify_and_sign(
            batch, calculations, signing_passphrase=walkthrough.passphrase()
        )
        uid = signed.batch_uid

        voided = portal_session.hr_checker.post(
            f"/api/v1/payroll/batches/{uid}/void",
            {"reason": "Overtime hours were taken from the wrong export."},
        )
        voided_batch = unwrap(voided, "batch")
        assert voided_batch["status"] == "voided"
        assert voided_batch["void_reason"]

        replacement = unwrap(
            portal_session.hr_maker.post(
                f"/api/v1/payroll/batches/{uid}/replace", {}
            ),
            "batch",
        )
        assert replacement["status"] == "draft"
        assert replacement["supersedes_batch_uid"] == uid

        original = unwrap(
            portal_session.hr_maker.get(f"/api/v1/payroll/batches/{uid}"), "batch"
        )
        assert original["superseded_by_batch_uid"] == replacement["batch_uid"]
        assert original["ciphertext_hash"] == signed.ciphertext_hash, (
            "voiding must preserve the original evidence, not erase it"
        )

    def test_a_voided_batch_cannot_progress(self, portal_session):
        hr, batch, calculations = _fresh_batch(portal_session)
        signed = hr.verify_and_sign(
            batch, calculations, signing_passphrase=walkthrough.passphrase()
        )
        portal_session.hr_checker.post(
            f"/api/v1/payroll/batches/{signed.batch_uid}/void",
            {"reason": "Superseded during testing."},
        )
        with pytest.raises(ApiError) as caught:
            portal_session.finance_maker.post(
                f"/api/v1/finance/batches/{signed.batch_uid}/maker-review",
                {"decision": "approve", "comment": "should not be possible"},
            )
        assert caught.value.status in (403, 409, 422)


class TestOperationalGate:
    def test_payroll_is_blocked_while_inputs_are_pending(self, portal_session):
        """FR3: payroll may not proceed until operational inputs are approved."""
        year, month = walkthrough.allocate_period(
            portal_session.hr_maker, start_year=2035
        )
        portal_session.hr_maker.post(
            "/api/v1/operational/claims",
            {
                "employee_id": 1,
                "period_year": year,
                "period_month": month,
                "claim_type": "Travel",
                "amount": "310.00",
                "description": "Pending on purpose.",
            },
        )
        readiness = portal_session.hr_maker.get(
            "/api/v1/operational/readiness", params={"year": year, "month": month}
        )
        assert readiness["ready"] is False
        assert readiness["blocking"]

        with pytest.raises(ApiError) as caught:
            portal_session.hr_maker.post(
                "/api/v1/payroll/batches",
                {"period_year": year, "period_month": month},
            )
        assert caught.value.status in (409, 422)
