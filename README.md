# Homomorphic Encryption HR Payroll System

[![CI](https://github.com/AImran546/homomorphic-encryption-hr-payroll-system/actions/workflows/ci.yml/badge.svg)](https://github.com/AImran546/homomorphic-encryption-hr-payroll-system/actions/workflows/ci.yml)

**AwanaSecure Payroll.** How to make a change: [`CONTRIBUTING.md`](CONTRIBUTING.md).

A homomorphic-encryption-based HR payroll system for Malaysian SMEs, built as the
PSM 2 prototype for **Homomorphic-Encryption-Based HR Salary Calculation System**
(Universiti Teknologi Malaysia), with Mas Awana Services Sdn Bhd as the case
study.

Salary components are encrypted with CKKS **in the HR browser**. The server
computes net pay **on the ciphertext**. Only a separate Finance Decryption
Service holds the secret key. The application API and its database never see a
salary figure at all.

> Synthetic data only. Every employee, NRIC and bank account in this repository
> is invented.

---

## What it does

- **Real authentication and RBAC.** Seven roles, Argon2id password hashing,
  expiring JWTs in HttpOnly cookies, refresh rotation with reuse detection,
  account lockout, rate limiting, and a server-side role check on every one of
  54 protected operations.
- **Real client-side encryption.** `node-seal` (Microsoft SEAL 4.1) packs each
  employee's 16 salary components into one CKKS ciphertext before anything
  leaves the browser.
- **Real homomorphic computation.** A separate service evaluates net pay with a
  masked multiplication, a rescale and four rotate-and-add steps. It holds
  evaluation keys only and has no way to construct a `Decryptor`.
- **Real signatures.** ECDSA P-256 over a canonical payload, signed with a key
  unwrapped in the signer's own browser under a passphrase the server never
  receives — verified independently three times.
- **Real tamper evidence.** A hash-chained, append-only audit log enforced by
  PostgreSQL triggers, plus write-once ciphertext and immutable signed batches.
- **Real separation.** Five distinct people must touch a batch before anyone is
  paid, enforced by schema constraints rather than by the UI.

---

## Architecture

```
frontend (React + TS)  ──►  API (Flask)  ──►  HE engine (Flask + Microsoft SEAL)
     :5173                    :8001              :8002   public + eval keys only
  browser CKKS                no keys              │
  browser ECDSA               no plaintext         │
        │                          │               │
        └──────────────────────────┴───────────────┴──►  Finance Decryption Service
                                                              :8003  SOLE secret key
                                                                    │
                                                                    ▼
                                                          External bank simulator
                                                              :8004  no key at all
```

Full detail, including the threat model and the SEAL interoperability decision:
[`docs/security-architecture.md`](docs/security-architecture.md).

---

## Requirements

| | Version | Notes |
|---|---|---|
| Python | 3.11+ | verified on 3.14.3 |
| Node.js | 20.11+ | verified on 24.11; needed for the browser build *and* the SEAL worker |
| PostgreSQL | 15+ | or use the bundled provisioner below |
| Browser | Chrome/Edge 137+, Firefox 131+, Safari 18.4+ | `node-seal` 7 needs finalised WebAssembly exception handling |

Docker Desktop with a working Linux engine is optional — see
[Option A](#option-a-docker-compose).

---

## Setup

### Option A: Docker Compose

The intended path when hardware virtualisation is available.

```bash
cp .env.example .env
python scripts/generate_secrets.py --write --force
docker compose up --build
docker compose run --rm api alembic upgrade head
docker compose run --rm api python /app/scripts/seed.py
```

> Verified in a GitHub Codespace, since virtualisation is disabled on the
> original development machine (evidence:
> [`docs/evidence/environment-report.md`](docs/evidence/environment-report.md)).
> All five images build, all six containers reach healthy, and a full payroll
> cycle runs through them. Running it for the first time found four real
> defects, listed in [`docs/limitations.md`](docs/limitations.md) §1.
>
> On a fresh database, migrate before the dependent services need the schema:
>
> ```bash
> docker compose up -d postgres decryption-service
> docker compose exec decryption-service python /app/scripts/migrate.py --bank
> docker compose up -d
> docker compose exec api alembic upgrade head
> docker compose exec api python /app/scripts/seed.py --employees 10 --period 2026-07
> docker compose exec api python /app/scripts/register_signers.py
> ```

### Option B: native, no Docker

Works on Windows, macOS and Linux without admin rights, and needs no
virtualisation.

```bash
# 1. Python environment
python -m venv .venv
.venv/Scripts/python -m pip install -r services/api/requirements.txt      # Windows
# source .venv/bin/activate && pip install -r services/api/requirements.txt   # POSIX
.venv/Scripts/python -m pip install -e services/common

# 2. Node dependencies: the SEAL worker and the browser bundle
cd services/sealbridge && npm install && cd ../..
cd frontend && npm install && cd ..

# 3. PostgreSQL — downloads official binaries into .localdb/ and starts a server
#    on port 55432. Skip if you already have PostgreSQL and set DATABASE_URL.
.venv/Scripts/python scripts/local_postgres.py init

# 4. Secrets. Prints the generated demo password and signing passphrase.
.venv/Scripts/python scripts/generate_secrets.py --write --force

# 5. Migrate both databases and seed synthetic data
.venv/Scripts/python scripts/migrate.py
.venv/Scripts/python scripts/seed.py --employees 10 --period 2026-07

# 6. Start everything
.venv/Scripts/python scripts/dev.py up
```

`scripts/local_postgres.py init` writes the connection URLs it created to
`.localdb/connection.json`; paste them into `.env` if they differ from the
generated defaults.

Then open **http://127.0.0.1:5173**.

| Service | URL | Holds |
|---|---|---|
| Frontend | http://127.0.0.1:5173 | public key, in-browser plaintext during entry |
| Application API | http://127.0.0.1:8001 | no keys, no plaintext |
| HE engine | http://127.0.0.1:8002 | public + evaluation keys |
| Finance Decryption Service | http://127.0.0.1:8003 | **the secret key** |
| External bank simulator | http://127.0.0.1:8004 | nothing |

Stop with `python scripts/dev.py down`, check with `python scripts/dev.py status`,
and read `logs/<service>.log` when something misbehaves.

---

## Demo accounts

`scripts/seed.py` creates one account per role and prints the credentials. The
password and signing passphrase are generated per install and stored in `.env`
as `SEED_DEFAULT_PASSWORD` and `SEED_SIGNING_PASSPHRASE`.

| Username | Role | Can |
|---|---|---|
| `sysadmin` | System Administrator | users, roles, key versions |
| `hr.maker` | HR Maker | employees, operational inputs, payroll entry |
| `hr.checker` | HR Checker | verify, encrypt, sign, void |
| `hr.manager` | HR Manager | approve operational inputs |
| `finance.maker` | Finance Maker | first Finance review |
| `finance.checker` | Finance Checker | second Finance approval |
| `finance.approver` | Finance Approver | authorise decryption, release payment |

There is no shared password and no role selector: your permissions come from the
account you sign in as. The HR Checker and the Finance roles also need the
signing passphrase when they approve.

### Walkthrough

1. **`hr.manager`** — Operational inputs. Approve anything still submitted for
   the period. Payroll cannot start until the period is clear.
2. **`hr.maker`** — Payroll entry. Create a batch, load the approved inputs,
   type the salary components (they stay in this browser), then *Submit for
   checking*. Only the employee ids are sent.
3. **`hr.checker`** — sign out, sign back in **in the same browser tab**, open
   Verify & sign. Check the figures, confirm both statements, enter your password
   and signing passphrase. The browser encrypts every line, hashes the batch,
   signs it, submits, and clears the plaintext in front of you.
4. **`finance.maker`** then **`finance.checker`** — Finance review. You see the
   control total, the budget, the ciphertext hash and the signature status. There
   is no screen here that can show an individual salary.
5. **`finance.approver`** — authorise controlled decryption, then open
   *Decryption & release*: decrypt, watch the reconciliation, release the payment,
   and open the payslips once the bank confirms.

Step 3 must happen in the same browser session as step 2 — the draft never
leaves it, by design.

---

## Testing

```bash
# Microsoft SEAL: encryption, evaluation, decryption, wrong key, tampering
cd services/sealbridge && npm test && cd ../..

# Everything else. Needs the stack up (scripts/dev.py up).
.venv/Scripts/python -m pytest tests/ -q

# Faster subsets
.venv/Scripts/python -m pytest tests/test_payroll_calculations.py -q   # no services needed
.venv/Scripts/python -m pytest tests/ -q -m "not slow"
```

| Suite | Tests | Covers |
|---|---|---|
| `services/sealbridge/test/ckks.test.mjs` | 7 | CKKS round trip, packing, aggregation, wrong key, tampered ciphertext, capability separation |
| `tests/test_payroll_calculations.py` | 30 | EPF/SOCSO/EIS/PCB boundaries, overtime, unpaid leave, net-pay identity |
| `tests/test_security_boundaries.py` | 40 | authentication, the RBAC matrix, key custody, database plaintext sweeps, audit integrity, step-up, signing-key custody |
| `tests/test_e2e_workflow.py` | 35 | the full Maker→Checker→Finance→Decryption→Paid flow, NFR5 accuracy, immutability, tamper rejection, void-and-replace, reports, the FR3 gate |
| `tests/test_decryption_boundary.py` | 15 | direct attacks on the decryption boundary: tampered, reordered and dropped ciphertext, forged and substituted signatures, unknown key version, packing mismatch, inflated control total, replay and relabelling |
| `tests/test_zz_rate_limiting.py` | 2 | throttling and account lockout (runs last: it exhausts the login window) |
| `services/he-engine/tests/` | 16 | the evaluation tier in isolation |

Current result: **123 passed** (cross-service), **16 passed** (HE engine) and
**7 passed** (Microsoft SEAL): 146 tests. CI runs all of them on every pull
request. The SEAL tests need Node 24.

Frontend type checking and build:

```bash
cd frontend && npx tsc -b --noEmit && npm run build
```

---

## Benchmarks

```bash
.venv/Scripts/python bench/run_benchmark.py                 # 10, 50 and 100 employees
.venv/Scripts/python bench/run_benchmark.py --sizes 10 --repeat 3
```

Drives the real stack end to end and writes JSON and Markdown to
`bench/results/`. The committed baseline is
[`bench/results/baseline/benchmark.md`](bench/results/baseline/benchmark.md).

| Employees | Client encryption | HE evaluation | Decryption | Total | Max error |
|---:|---:|---:|---:|---:|---:|
| 10 | 445 ms | 482 ms | 957 ms | 3.7 s | RM0.000019 |
| 50 | 2,061 ms | 2,240 ms | 1,904 ms | 10.2 s | RM0.000093 |
| 100 | 4,132 ms | 4,609 ms | 3,089 ms | 18.5 s | RM0.000187 |

Ciphertext is a steady 322 KiB per employee. Errors are pre-rounding; every
payslip matches the plaintext baseline exactly after rounding to the sen.

---

## Repository layout

```
frontend/                    React 19 + TypeScript portals; browser CKKS and ECDSA
services/
  api/                       Flask application API, RBAC, workflow, audit  (:8001)
    migrations/              Alembic: schema, then audit guards and reference data
  he-engine/                 ciphertext-only evaluation                    (:8002)
  decryption-service/        SOLE CKKS secret-key holder                   (:8003)
  bank-sim/                  external bank, outside the trust boundary     (:8004)
  sealbridge/                Microsoft SEAL worker shared by both tiers
  common/                    canonical JSON, signing, envelope, payroll oracle
scripts/                     secrets, local postgres, migrate, seed, dev runner,
                             OpenAPI generator, environment probe
tests/                       cross-service integration, security and e2e suites
bench/                       benchmark harness and committed baseline
docs/                        architecture, traceability, limitations, OpenAPI
legacy-preview/              the pre-correction Cloudflare/D1 demonstrator
```

---

## Documentation

| Document | Contents |
|---|---|
| [`docs/security-architecture.md`](docs/security-architecture.md) | trust boundaries, key custody, data flow, cryptography, threat model |
| [`docs/requirements-traceability.md`](docs/requirements-traceability.md) | FR1–FR12 and NFR1–NFR6 mapped to code and tests |
| [`docs/limitations.md`](docs/limitations.md) | what this prototype does not do, and why |
| [`docs/api/openapi.yaml`](docs/api/openapi.yaml) | generated from the live route map, including the real role checks |
| [`docs/build-contract.md`](docs/build-contract.md) | the internal specification the services were built against |
| [`docs/evidence/environment-report.md`](docs/evidence/environment-report.md) | reproducible capability probe of the build machine |

Regenerate the API spec after changing a route:

```bash
.venv/Scripts/python scripts/generate_openapi.py
```

---

## Key rotation

```bash
# As the System Administrator, through the UI: Key versions → Rotate
# or directly:
curl -X POST http://127.0.0.1:8001/api/v1/admin/key-versions/rotate \
     -H "Content-Type: application/json" -d '{"reason":"scheduled rotation"}'
```

The decryption service generates a new context and key pair, marks the previous
version `retired` and **keeps it**, so batches already encrypted under it stay
decryptable for the seven-year retention period. New batches bind to the new
version; the HE engine and the decryption service both reject a key or packing
mismatch before performing any operation.

---

## Honest scope

This is a final-year-project prototype. It is genuinely encrypted end to end and
the trust boundaries are real, but several things are development-grade on
purpose: the KEK sits in an environment variable rather than an HSM, services
authenticate with a shared token rather than mutual TLS, local traffic is plain
HTTP, PCB is a transparent estimate rather than a certified LHDN engine, and the
bank moves no money.

The complete list, with what production would require instead, is in
[`docs/limitations.md`](docs/limitations.md). Nothing simulated is described
anywhere in this repository as production security.
