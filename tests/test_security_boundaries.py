"""The security properties the whole design exists to provide.

Every test here asserts something that, if it failed, would mean the
architecture is decorative: the secret key stays in one service, plaintext
salary never lands in the application database, authorisation is a server-side
decision, and tampered evidence is refused.

Sessions are shared through the ``role_client`` fixture. The login endpoint is
genuinely rate limited, so a suite that authenticated per test would spend the
budget proving nothing; the limiter itself is exercised in
``test_zz_rate_limiting.py``, which runs last for the same reason.
"""

from __future__ import annotations

import base64
import os
import re
import secrets

import pytest
import requests
from sqlalchemy import text

from tests.harness.client import ApiError, PortalClient
from tests.harness.walkthrough import ACCOUNTS

pytestmark = pytest.mark.integration

API = os.environ.get("API_URL", "http://127.0.0.1:8001")
HE_ENGINE = os.environ.get("HE_ENGINE_URL", "http://127.0.0.1:8002")
DECRYPTION = os.environ.get("DECRYPTION_SERVICE_URL", "http://127.0.0.1:8003")
BANK_SIM = os.environ.get("BANK_SIM_URL", "http://127.0.0.1:8004")

SECRETISH = re.compile(r"secret[_-]?key|private[_-]?key", re.IGNORECASE)


def _walk_keys(value, prefix: str = ""):
    if isinstance(value, dict):
        for key, item in value.items():
            yield f"{prefix}{key}"
            yield from _walk_keys(item, f"{prefix}{key}.")
    elif isinstance(value, list):
        for item in value:
            yield from _walk_keys(item, prefix)


# --------------------------------------------------------------------------
# FR1: authentication
# --------------------------------------------------------------------------


class TestAuthentication:
    def test_every_table_4_1_role_authenticates_with_its_own_role(self, role_client):
        seen = set()
        for role in ACCOUNTS:
            me = role_client(role).me()
            assert me["user"]["role"]["code"] == role
            seen.add(role)
        assert seen == set(ACCOUNTS)

    def test_wrong_password_and_unknown_user_are_indistinguishable(self, credentials):
        password, _ = credentials
        wrong = requests.post(
            f"{API}/api/v1/auth/login",
            json={"username": "hr.maker", "password": password + "x"},
            timeout=30,
        )
        unknown = requests.post(
            f"{API}/api/v1/auth/login",
            json={"username": "no.such.user", "password": password},
            timeout=30,
        )
        assert wrong.status_code == unknown.status_code == 401
        assert wrong.json() == unknown.json(), "the response is a username oracle"

    def test_error_text_leaks_no_internals(self):
        response = requests.post(
            f"{API}/api/v1/auth/login",
            json={"username": "hr.maker", "password": "definitely-not-it"},
            timeout=30,
        )
        body = response.text.lower()
        for forbidden in ("argon2", "traceback", "select ", "psycopg", "sqlalchemy"):
            assert forbidden not in body

    def test_unauthenticated_access_is_refused(self):
        assert requests.get(f"{API}/api/v1/employees", timeout=30).status_code == 401

    def test_forged_token_is_refused(self):
        response = requests.get(
            f"{API}/api/v1/employees",
            headers={"Authorization": "Bearer not.a.real.token"},
            timeout=30,
        )
        assert response.status_code in (401, 422)

    def test_security_headers_are_present(self):
        response = requests.get(f"{API}/health", timeout=30)
        assert response.headers.get("X-Content-Type-Options") == "nosniff"
        assert response.headers.get("X-Frame-Options") == "DENY"
        assert "no-store" in (response.headers.get("Cache-Control") or "")


# --------------------------------------------------------------------------
# FR1: authorisation is a server-side decision on every endpoint
# --------------------------------------------------------------------------


DENIED_MATRIX = [
    ("hr_maker", "GET", "/api/v1/admin/users"),
    ("hr_maker", "POST", "/api/v1/admin/key-versions/rotate"),
    ("hr_checker", "GET", "/api/v1/admin/users"),
    ("hr_manager", "POST", "/api/v1/employees"),
    ("hr_manager", "GET", "/api/v1/finance/queue"),
    ("finance_maker", "GET", "/api/v1/employees"),
    ("finance_maker", "POST", "/api/v1/payroll/batches"),
    ("finance_checker", "POST", "/api/v1/employees"),
    ("finance_approver", "POST", "/api/v1/employees"),
    ("system_administrator", "POST", "/api/v1/payroll/batches"),
    ("system_administrator", "GET", "/api/v1/finance/queue"),
]


class TestAuthorisation:
    @pytest.mark.parametrize("role,method,path", DENIED_MATRIX)
    def test_role_is_refused(self, role_client, role, method, path):
        with pytest.raises(ApiError) as caught:
            role_client(role).request(
                method, path, json=None if method == "GET" else {}
            )
        assert caught.value.status == 403, (
            f"{role} reached {method} {path} with {caught.value.status}"
        )

    def test_hr_manager_may_decide_but_not_create(self, role_client):
        with pytest.raises(ApiError) as caught:
            role_client("hr_manager").post(
                "/api/v1/operational/claims",
                {
                    "employee_id": 1,
                    "period_year": 2031,
                    "period_month": 1,
                    "claim_type": "Travel",
                    "amount": "100.00",
                },
            )
        assert caught.value.status == 403

    def test_finance_cannot_see_an_employee_roster(self, role_client):
        """FR9: Finance reviews aggregates, never individual records."""
        for role in ("finance_maker", "finance_checker"):
            with pytest.raises(ApiError) as caught:
                role_client(role).get("/api/v1/employees")
            assert caught.value.status == 403

    def test_disabled_account_loses_access(self, credentials, role_client):
        password, _ = credentials
        admin = role_client("system_administrator")
        suffix = secrets.token_hex(4)
        victim = PortalClient()
        try:
            created = admin.post(
                "/api/v1/admin/users",
                {
                    "username": f"temp.{suffix}",
                    "email": f"temp.{suffix}@masawana.example",
                    "full_name": "Temporary Account",
                    "password": password,
                    "role_code": "hr_maker",
                },
            )
            user = created.get("user", created)
            victim.login(user["username"], password)
            assert victim.me()["user"]["username"] == user["username"]

            admin.post(f"/api/v1/admin/users/{user['id']}/disable", {})

            with pytest.raises(ApiError) as caught:
                victim.get("/api/v1/employees")
            assert caught.value.status in (401, 403)
        finally:
            victim.session.close()


# --------------------------------------------------------------------------
# NFR1: the CKKS secret key never leaves the decryption service
# --------------------------------------------------------------------------


class TestKeyCustody:
    def test_browser_context_carries_public_material_only(self, role_client):
        context = role_client("hr_maker").crypto_context()
        assert context.get("public_key_b64") and context.get("params_b64")
        for key in _walk_keys(context):
            assert not SECRETISH.search(key), f"crypto context exposed {key}"

    def test_evaluation_material_carries_no_secret_key(self):
        response = requests.get(
            f"{DECRYPTION}/v1/keys/evaluation",
            headers={"X-Service-Token": os.environ["SERVICE_TOKEN"]},
            timeout=180,
        )
        assert response.status_code == 200
        body = response.json()
        assert body.get("relin_keys_b64") and body.get("galois_keys_b64")
        for key in _walk_keys(body):
            assert not SECRETISH.search(key), f"evaluation material exposed {key}"

    def test_no_published_endpoint_returns_key_material(self):
        token = os.environ["SERVICE_TOKEN"]
        for path in ("/health", "/v1/keys/active", "/v1/keys/evaluation", "/v1/keys"):
            response = requests.get(
                f"{DECRYPTION}{path}",
                headers={"X-Service-Token": token},
                timeout=180,
            )
            if response.status_code >= 400:
                continue
            for key in _walk_keys(response.json()):
                assert not SECRETISH.search(key), f"{path} exposed {key}"

    def test_he_engine_reports_no_decrypt_capability(self):
        body = requests.get(f"{HE_ENGINE}/health", timeout=30).json()
        capabilities = body.get("capabilities") or {}
        assert capabilities.get("decrypt") in (False, None)
        for key in _walk_keys(body):
            assert not SECRETISH.search(key)

    def test_bank_simulator_holds_no_ckks_key(self):
        response = requests.get(f"{BANK_SIM}/health", timeout=30)
        assert response.status_code == 200
        assert not SECRETISH.search(response.text)
        assert "ckks" not in response.text.lower()

    def test_service_endpoints_require_the_service_token(self):
        for base, path in ((HE_ENGINE, "/v1/context"), (DECRYPTION, "/v1/keys/active")):
            assert requests.get(f"{base}{path}", timeout=30).status_code in (401, 403)
            assert requests.get(
                f"{base}{path}", headers={"X-Service-Token": "wrong"}, timeout=30
            ).status_code in (401, 403)


# --------------------------------------------------------------------------
# NFR1: no plaintext salary in the application database
# --------------------------------------------------------------------------


SALARY_WORDS = (
    "basic",
    "allowance",
    "bonus",
    "overtime_pay",
    "gross",
    "net_pay",
    "netpay",
    "salary",
    "pcb",
    "epf",
    "socso",
    "eis",
    "zakat",
)

#: A column name may contain a salary word and still be legitimate when it
#: holds ciphertext, a digest or a byte count rather than a value.
CIPHERTEXT_SUFFIXES = ("_ct", "_sha256", "_bytes")


class TestDatabaseHasNoPlaintextSalary:
    def test_no_numeric_salary_column_exists(self, application_engine):
        with application_engine.connect() as connection:
            rows = connection.execute(
                text(
                    """
                    SELECT table_name, column_name, data_type
                    FROM information_schema.columns
                    WHERE table_schema = 'public'
                      AND data_type IN ('numeric','double precision','real',
                                        'integer','bigint','money')
                    ORDER BY table_name, column_name
                    """
                )
            ).all()

        offenders = [
            f"{table}.{column} ({data_type})"
            for table, column, data_type in rows
            if any(word in column.lower() for word in SALARY_WORDS)
            and not column.lower().endswith(CIPHERTEXT_SUFFIXES)
        ]
        assert offenders == [], (
            "these numeric columns look like plaintext salary: " + ", ".join(offenders)
        )

    def test_the_only_plaintext_money_columns_are_authorised(self, application_engine):
        """Table 4.9 authorises the batch aggregate; nothing else is money."""
        with application_engine.connect() as connection:
            rows = connection.execute(
                text(
                    """
                    SELECT table_name, column_name
                    FROM information_schema.columns
                    WHERE table_schema = 'public'
                      AND data_type = 'numeric'
                      AND numeric_scale = 2
                      AND numeric_precision = 12
                    ORDER BY table_name, column_name
                    """
                )
            ).all()
        found = {f"{table}.{column}" for table, column in rows}
        allowed = {
            # The one authorised plaintext aggregate (Table 4.9).
            "payroll_batch.signed_control_total",
            # A budget the Finance Maker sets; not derived from any salary.
            "payroll_batch.budget_amount",
            # The batch total actually sent to the bank, after decryption.
            "payment_status.aggregate_amount",
            # An expense reimbursement: an operational input in report scope
            # (section 4.4.4), reviewed in plaintext by the HR Manager.
            "claim_request.amount",
        }
        assert found <= allowed, f"unexpected plaintext money: {sorted(found - allowed)}"

    def test_payroll_lines_hold_ciphertext_only(self, application_engine):
        with application_engine.connect() as connection:
            row = (
                connection.execute(
                    text(
                        """
                        SELECT count(*) AS lines,
                               count(packed_components_ct) AS with_components,
                               min(octet_length(packed_components_ct)) AS smallest
                        FROM payroll_line
                        """
                    )
                )
                .mappings()
                .one()
            )
        if row["lines"] == 0:
            pytest.skip("no payroll lines yet; run the end-to-end test first")
        assert row["with_components"] == row["lines"]
        assert row["smallest"] > 10_000, "a CKKS ciphertext is never this small"

    def test_ciphertext_is_not_readable_structured_data(self, application_engine):
        with application_engine.connect() as connection:
            blob = connection.execute(
                text("SELECT packed_components_ct FROM payroll_line LIMIT 1")
            ).scalar()
        if blob is None:
            pytest.skip("no payroll lines yet")
        printable = bytes(b for b in blob if 32 <= b < 127)
        assert b"basic" not in printable and b"net_pay" not in printable
        assert len(printable) < len(blob) * 0.6, "this does not look encrypted"

    def test_audit_log_records_no_salary_or_credential(self, application_engine):
        with application_engine.connect() as connection:
            rows = (
                connection.execute(
                    text(
                        "SELECT detail::text FROM audit_log ORDER BY seq DESC LIMIT 1000"
                    )
                )
                .scalars()
                .all()
            )
        # Match the JSON *key*, not the word: {"mechanism": "password"} is a
        # legitimate description of how a user authenticated.
        banned = (
            '"net_pay":',
            '"gross_pay":',
            '"basic":',
            '"password":',
            '"passphrase":',
            '"components":',
            '"secret_key":',
        )
        for detail in rows:
            lowered = (detail or "").lower()
            for needle in banned:
                assert needle not in lowered, f"audit detail leaked {needle}"


# --------------------------------------------------------------------------
# NFR3: append-only, tamper-evident audit
# --------------------------------------------------------------------------


class TestAuditIntegrity:
    def test_chain_verifies(self, role_client):
        result = role_client("system_administrator").get("/api/v1/admin/audit/verify")
        assert result["valid"] is True, result
        assert result["checked"] > 0

    @pytest.mark.parametrize(
        "statement",
        [
            "UPDATE audit_log SET action = 'tampered' WHERE seq = 1",
            "DELETE FROM audit_log WHERE seq = 1",
        ],
    )
    def test_database_refuses_to_rewrite_history(self, application_engine, statement):
        with application_engine.connect() as connection:
            with pytest.raises(Exception) as caught:
                connection.execute(text(statement))
                connection.commit()
            assert "append-only" in str(caught.value).lower()
            connection.rollback()


# --------------------------------------------------------------------------
# Step-up re-authentication
# --------------------------------------------------------------------------


class TestStepUp:
    def test_wrong_password_is_refused(self, role_client):
        with pytest.raises(ApiError) as caught:
            role_client("hr_checker").post(
                "/api/v1/auth/step-up",
                {"password": "not-the-password", "action": "batch.verify_and_sign"},
            )
        assert caught.value.status == 401

    def test_unknown_action_is_refused(self, role_client, credentials):
        password, _ = credentials
        with pytest.raises(ApiError) as caught:
            role_client("hr_checker").post(
                "/api/v1/auth/step-up",
                {"password": password, "action": "batch.do_whatever_i_want"},
            )
        assert caught.value.status in (400, 422)

    def test_a_nonce_is_issued_to_an_authenticated_caller(self, role_client, credentials):
        password, _ = credentials
        nonce = role_client("hr_maker").post(
            "/api/v1/auth/step-up",
            {"password": password, "action": "batch.verify_and_sign"},
        )["nonce"]
        assert isinstance(nonce, str) and len(nonce) > 20


# --------------------------------------------------------------------------
# Signing key custody
# --------------------------------------------------------------------------


class TestSigningKeyCustody:
    def test_only_the_wrapped_private_key_is_served(self, role_client):
        material = role_client("hr_checker").get("/api/v1/auth/signing-key")
        assert set(material) >= {
            "wrapped_b64",
            "salt_b64",
            "iterations",
            "public_key_b64",
        }
        assert material["iterations"] >= 100_000
        wrapped = base64.b64decode(material["wrapped_b64"])
        assert len(wrapped) > 32
        # A PKCS#8 EC private key begins 0x30 0x81/0x82; the sealed blob must not.
        assert wrapped[0] != 0x30, "the private key appears to be served unwrapped"

    def test_the_wrong_passphrase_cannot_unwrap(self, role_client):
        from awana_common.signing import SigningError

        with pytest.raises(SigningError):
            role_client("hr_checker").signing_key("obviously-the-wrong-passphrase")

    def test_the_right_passphrase_produces_a_usable_key(self, role_client, credentials):
        from awana_common.signing import sign_payload, verify_payload

        _, passphrase = credentials
        client = role_client("hr_checker")
        private_der = client.signing_key(passphrase)
        material = client.get("/api/v1/auth/signing-key")
        public_spki = base64.b64decode(material["public_key_b64"])

        signature = sign_payload(private_der, b"canonical-batch-payload")
        assert verify_payload(public_spki, b"canonical-batch-payload", signature)
        assert not verify_payload(public_spki, b"a different payload", signature)
