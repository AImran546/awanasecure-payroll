"""Brute-force throttling.

Named to sort last on purpose: this test deliberately exhausts the login rate
limit for the calling address, so anything that authenticates afterwards would
be throttled through no fault of its own.
"""

from __future__ import annotations

import os
import secrets
import time

import pytest
import requests

pytestmark = [pytest.mark.integration, pytest.mark.slow]

API = os.environ.get("API_URL", "http://127.0.0.1:8001")


def test_account_lockout_survives_the_correct_password(live_stack, credentials):
    """A locked account must not open just because the right password arrives.

    Uses a throwaway account so the demo logins stay usable.
    """
    password, _ = credentials
    from tests.harness.client import ApiError, PortalClient
    from tests.harness.walkthrough import sign_in

    admin = sign_in("system_administrator")
    suffix = secrets.token_hex(4)
    username = f"lockout.{suffix}"
    try:
        admin.post(
            "/api/v1/admin/users",
            {
                "username": username,
                "email": f"{username}@masawana.example",
                "full_name": "Lockout Probe",
                "password": password,
                "role_code": "hr_maker",
            },
        )

        # One more than MAX_LOGIN_FAILURES (5). Staying under the 10-per-minute
        # login limit is what lets this test reach the lockout at all; if an
        # earlier test already used up the window, wait for the next one.
        failures = 0
        give_up_at = time.monotonic() + 75
        while failures < 6:
            response = requests.post(
                f"{API}/api/v1/auth/login",
                json={"username": username, "password": "wrong-on-purpose"},
                timeout=30,
            )
            if response.status_code == 429:
                assert time.monotonic() < give_up_at, "the login limit never reopened"
                time.sleep(5)
                continue
            failures += 1

        client = PortalClient()
        with pytest.raises(ApiError) as caught:
            client.login(username, password)
        assert caught.value.status in (401, 403), (
            f"the account accepted the correct password after {failures} failures"
        )
    finally:
        admin.logout()


def test_repeated_failed_logins_are_throttled(live_stack):
    """The limiter must refuse eventually, and say so without leaking."""
    attempts = 0
    limited = False
    for _ in range(400):
        attempts += 1
        response = requests.post(
            f"{API}/api/v1/auth/login",
            json={"username": f"probe-{secrets.token_hex(4)}", "password": "x"},
            timeout=30,
        )
        if response.status_code == 429:
            limited = True
            body = response.json()
            assert body["error"]["code"] == "too_many_requests"
            # The refusal must not disclose which account was being probed.
            assert "probe-" not in response.text
            break
        assert response.status_code == 401

    assert limited, f"brute force was never throttled after {attempts} attempts"
