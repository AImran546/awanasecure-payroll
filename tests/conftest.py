"""Shared fixtures for the cross-service test suite.

Tests are split in two by dependency:

  * unit tests import ``awana_common`` and run anywhere;
  * integration and end-to-end tests need the live stack and the seeded
    database, and are skipped with a printed reason when it is not up, rather
    than failing in a way that looks like a defect in the code under test.

Start the stack with ``python scripts/dev.py up`` before running the full suite.
"""

from __future__ import annotations

import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for path in (str(ROOT), str(ROOT / "services" / "common")):
    if path not in sys.path:
        sys.path.insert(0, path)

try:
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env", override=False)
except ImportError:  # pragma: no cover
    pass

SERVICES = {
    "api": os.environ.get("API_URL", "http://127.0.0.1:8001") + "/health",
    "he-engine": os.environ.get("HE_ENGINE_URL", "http://127.0.0.1:8002") + "/health",
    "decryption-service": os.environ.get(
        "DECRYPTION_SERVICE_URL", "http://127.0.0.1:8003"
    )
    + "/health",
    "bank-sim": os.environ.get("BANK_SIM_URL", "http://127.0.0.1:8004") + "/health",
}


def _reachable(url: str, timeout: float = 3.0) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return response.status < 500
    except (urllib.error.HTTPError, urllib.error.URLError, OSError):
        return False


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers", "integration: needs the live stack (python scripts/dev.py up)"
    )
    config.addinivalue_line("markers", "e2e: full workflow, slow")
    config.addinivalue_line("markers", "slow: takes more than a few seconds")


@pytest.fixture(scope="session")
def stack_up() -> dict[str, bool]:
    return {name: _reachable(url) for name, url in SERVICES.items()}


@pytest.fixture(scope="session")
def live_stack(stack_up: dict[str, bool]) -> None:
    missing = sorted(name for name, ok in stack_up.items() if not ok)
    if missing:
        message = (
            "the live stack is not running: "
            + ", ".join(missing)
            + ". Start it with `python scripts/dev.py up`."
        )
        # CI sets REQUIRE_LIVE_STACK=1: there, a stack that is down must fail the
        # check. Skipping would show a green tick for tests that never ran.
        if os.environ.get("REQUIRE_LIVE_STACK") == "1":
            pytest.fail(message)
        pytest.skip(message)


@pytest.fixture(scope="session")
def credentials(live_stack: None) -> tuple[str, str]:
    password = os.environ.get("SEED_DEFAULT_PASSWORD", "").strip()
    passphrase = os.environ.get("SEED_SIGNING_PASSPHRASE", "").strip()
    if not password or not passphrase:
        pytest.skip(
            "SEED_DEFAULT_PASSWORD / SEED_SIGNING_PASSPHRASE are not set. "
            "Run `python scripts/generate_secrets.py --write` then `python scripts/seed.py`."
        )
    return password, passphrase


@pytest.fixture(scope="session")
def portal_session(credentials: tuple[str, str]):
    """Six signed-in role sessions, shared across the module for speed."""
    from tests.harness.walkthrough import Session

    session = Session.open()
    yield session
    session.close()


@pytest.fixture(scope="session")
def role_client(portal_session):
    """Look up one of the six shared sessions by role code.

    Tests reuse these rather than signing in per test, because the login
    endpoint is genuinely rate limited and a suite that logs in a hundred times
    would spend the whole budget proving nothing.
    """
    mapping = {
        "hr_maker": portal_session.hr_maker,
        "hr_checker": portal_session.hr_checker,
        "hr_manager": portal_session.hr_manager,
        "finance_maker": portal_session.finance_maker,
        "finance_checker": portal_session.finance_checker,
        "finance_approver": portal_session.finance_approver,
    }

    def _lookup(role: str):
        if role not in mapping:
            from tests.harness.walkthrough import sign_in

            mapping[role] = sign_in(role)
        return mapping[role]

    yield _lookup
    for role, client in list(mapping.items()):
        if role not in {
            "hr_maker",
            "hr_checker",
            "hr_manager",
            "finance_maker",
            "finance_checker",
            "finance_approver",
        }:
            client.logout()


@pytest.fixture(scope="session")
def application_engine(live_stack: None):
    from sqlalchemy import create_engine

    url = os.environ.get("DATABASE_URL", "").strip()
    if not url:
        pytest.skip("DATABASE_URL is not set")
    engine = create_engine(url, future=True)
    yield engine
    engine.dispose()


#: Periods are allocated per test module so that concurrent or repeated runs do
#: not collide with the partial unique index on (period_year, period_month).
_period_counter = {"value": 0}


@pytest.fixture
def unique_period() -> tuple[int, int]:
    _period_counter["value"] += 1
    index = _period_counter["value"]
    base = 2030 + (index // 12)
    return base, (index % 12) + 1
