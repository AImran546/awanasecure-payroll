# AwanaSecure build contract

Internal specification that every service and the frontend must satisfy. It is
derived from the corrected report (Tables 4.1-4.3, sections 4.4-4.5) and is the
tie-breaker when two components disagree.

## 0. Non-negotiable invariants

1. A plaintext salary component exists in exactly two places: the authorised HR
   browser during entry, and inside the Finance Decryption Service after
   authorised decryption. Nowhere else -- not the API process, not PostgreSQL,
   not the HE engine, not logs, not error messages, not test fixtures checked
   into the repository.
2. The CKKS **secret key** exists only inside the Finance Decryption Service
   (`services/decryption-service`). No other service may hold, request, log or
   persist it. This service is what the task brief calls the "Bank Portal"; the
   report calls it the Finance Decryption Service. Same component, same custody.
3. `payroll_batch.signed_control_total` is the **only** permitted plaintext
   monetary value in the application database. It is a batch-level aggregate,
   authorised by Table 4.9, and covered by the HR Checker's signature.
4. Authorisation is decided server-side on every request. Navigation hiding is
   cosmetic.
5. A signed batch is immutable. Correction is void-and-replace with a link back
   to the preserved original.

## 1. Roles

Table 4.1 defines seven in-application roles. `bank_admin` is an eighth
identity that exists only in the external bank simulator, outside the company
trust boundary, and is never a valid role for the payroll API.

| code | portal | sees plaintext |
|---|---|---|
| `system_administrator` | Admin | no |
| `hr_maker` | HR | yes, before encryption |
| `hr_checker` | HR | yes, before encryption |
| `hr_manager` | HR | operational inputs only |
| `finance_maker` | Finance | aggregate and metadata only |
| `finance_checker` | Finance | aggregate and metadata only |
| `finance_approver` | Finance | authorised output only |
| `bank_admin` | Bank simulator | payment instruction only |

## 2. Services and ports

| service | dir | port | key material |
|---|---|---|---|
| frontend (React + TS + Vite) | `frontend/` | 5173 | context params + public key (in browser) |
| payroll API (Flask) | `services/api/` | 8001 | none |
| HE engine (Flask) | `services/he-engine/` | 8002 | params, public, relin, Galois |
| Finance Decryption Service (Flask) | `services/decryption-service/` | 8003 | **secret key** (sealed at rest) |
| external bank simulator (Flask) | `services/bank-sim/` | 8004 | none |
| PostgreSQL | - | 5432 | - |
| SEAL worker (Node) | `services/sealbridge/` | stdio | whatever its parent grants |

Service-to-service calls carry `X-Service-Token`. Browser-to-API calls carry an
HttpOnly, SameSite=Strict JWT cookie plus a CSRF header.

## 3. CKKS contract

Fixed by Table 2.5 and mirrored in `services/sealbridge/src/params.mjs` and
`services/common/awana_common/slots.py`:

- polynomial modulus degree 8192 (4096 slots)
- coefficient modulus chain [60, 40, 40, 60] bits
- scale 2^40, 128-bit security
- packing version `ckks-8192-block16-v1`

One employee occupies a 16-slot block in one ciphertext:

```
0 basic          4 claim                  8  employeeEis      12 employerEpf
1 allowance      5 unpaidLeaveDeduction   9  pcb              13 employerSocso
2 bonus          6 employeeEpf            10 zakat            14 employerEis
3 overtimePay    7 employeeSocso          11 otherDeduction   15 hrdfLevy
```

Net pay mask (the FR7 scalar multiplication):
`[1,1,1,1,1,-1,-1,-1,-1,-1,-1,-1,0,0,0,0]`, then rotate-and-add by 1, 2, 4, 8
so slot 0 holds net pay. Employer slots carry weight 0 -- they are employer
cost, not an employee deduction.

Serialisation is Microsoft SEAL's own format, base64 with zlib compression, via
`node-seal` in all three tiers. See section 9 for why.

## 4. Batch workflow

```
draft -> pending_hr_check -> signed -> computed -> pending_finance_maker
      -> pending_finance_checker -> pending_finance_approver
      -> approved_for_release -> decrypted -> paid
```
plus `rejected` (from any Finance stage) and `voided` (from signed onward).

Legal transitions, the role that may perform each one and the guards are
declared in `services/api/app/workflow.py`. Views must call
`workflow.apply_transition(...)` rather than assigning `batch.status`.

Step-up re-authentication is mandatory for `batch.verify_and_sign`,
`batch.finance_approver_authorise` and `batch.decrypt_inside_boundary`.

## 5. Signing

ECDSA P-256 / SHA-256, signature as raw 64-byte P1363. The signer's private key
is generated once, wrapped with AES-256-GCM under PBKDF2-HMAC-SHA256
(600 000 iterations) of a **signing passphrase that is never transmitted**, and
stored wrapped. The browser unwraps it with WebCrypto at Verify & Sign.

Canonical signing payload (canonical JSON, sorted keys, money as strings):

```json
{
  "batch_uid": "PR-2026-07-0001",
  "ciphertext_hash": "<64 hex>",
  "employee_ids": [1, 2, 3],
  "key_version_uid": "kv-...",
  "line_count": 3,
  "maker_user_id": 2,
  "nonce": "<step-up nonce>",
  "packing_version": "ckks-8192-block16-v1",
  "period_month": 7,
  "period_year": 2026,
  "signed_control_total": "51615.45",
  "signer_user_id": 3,
  "stage": "hr_verification"
}
```

`ciphertext_hash` is `awana_common.canonical.batch_ciphertext_hash`: SHA-256
over `"awanasecure/batch-ciphertext/v1"` then, in ascending employee id order,
`employee_id` (8 bytes big-endian) `|| len(ct)` (8 bytes) `|| ct`.

Verified at three points: when the signature is submitted, before Finance
approval, and again inside the decryption service before any secret key is used.

## 6. API surface (`/api/v1`)

All responses are JSON. Errors are `{"error": {"code", "message", "details"?}}`.

### auth
| method | path | roles |
|---|---|---|
| POST | `/auth/login` | public, rate limited |
| POST | `/auth/refresh` | refresh cookie |
| POST | `/auth/logout` | any |
| GET | `/auth/me` | any |
| POST | `/auth/step-up` | any |
| GET | `/auth/signing-key` | any with a key |
| POST | `/auth/signing-key` | any |
| POST | `/auth/change-password` | any |

### admin (`system_administrator`)
`GET/POST /admin/users`, `GET/PATCH /admin/users/<id>`,
`POST /admin/users/<id>/disable`, `POST /admin/users/<id>/enable`,
`GET /admin/roles`, `GET /admin/key-versions`,
`POST /admin/key-versions/rotate`, `GET /admin/audit/verify`,
`GET /admin/audit`.

### employees (`hr_maker` write; `hr_checker`, `hr_manager`, `system_administrator` read)
`GET /employees`, `POST /employees`, `GET/PATCH /employees/<id>`,
`POST /employees/<id>/deactivate`, `POST /employees/<id>/activate`,
`GET /employees/<id>/bank-account` (masked; `?reveal=1` needs step-up).

### operational
`GET /operational/summary`, and for each of `attendance`, `leave`, `claims`,
`overtime`: `GET`, `POST`, `PATCH /<id>`, `POST /<id>/submit` (`hr_maker`),
`POST /<id>/approve` and `POST /<id>/reject` (`hr_manager`).
`GET /operational/readiness?year=&month=` reports whether payroll may proceed.

### payroll
`GET /payroll/batches`, `POST /payroll/batches` (`hr_maker`),
`GET /payroll/batches/<uid>`,
`GET /payroll/batches/<uid>/preparation` (`hr_maker`, `hr_checker`),
`POST /payroll/batches/<uid>/submit-for-check` (`hr_maker`),
`POST /payroll/batches/<uid>/sign` (`hr_checker`, step-up),
`POST /payroll/batches/<uid>/compute`,
`POST /payroll/batches/<uid>/void`,
`POST /payroll/batches/<uid>/replace`,
`GET /payroll/batches/<uid>/timeline`.

`/preparation` returns employees and **approved** operational inputs only. It
never returns a salary figure; the browser reconstitutes the draft in memory.

`/sign` body:
```json
{
  "step_up_nonce": "...",
  "signed_control_total": "51615.45",
  "ciphertext_hash": "<64 hex>",
  "canonical_payload": { ... as section 5 ... },
  "signature_b64": "<88 chars>",
  "lines": [{"employee_id": 1, "ciphertext_b64": "..."}]
}
```

### finance
`GET /finance/queue`, `GET /finance/batches/<uid>/review`,
`POST /finance/batches/<uid>/maker-review`,
`POST /finance/batches/<uid>/checker-approve`,
`POST /finance/batches/<uid>/approver-authorise` (step-up),
`POST /finance/batches/<uid>/decrypt` (`finance_approver`, step-up),
`POST /finance/batches/<uid>/release` (`finance_approver`),
`GET/POST /finance/batches/<uid>/documents`.

`/review` must return only: period, status, employee count, budget,
`signed_control_total`, `ciphertext_hash`, signature verification status,
document metadata, approval timestamps. Returning a per-employee value here is
a defect.

### reports
`GET /reports/batch-status`, `GET /reports/batches/<uid>/summary`,
`GET /reports/batches/<uid>/payslips`,
`GET /reports/batches/<uid>/payroll-register`,
`GET /reports/batches/<uid>/statutory`, `GET /reports/payments`.

The last four proxy the decryption service and are available only once the
batch is `decrypted` or `paid`.

### system
`GET /health`, `GET /api/v1/system/info`, `GET /api/v1/system/crypto-context`.

## 7. HE engine API (`services/he-engine`, port 8002)

- `GET /health`
- `GET /v1/context` -> descriptor, fingerprints, capabilities. Never key bytes
  beyond what it already publishes, and never a secret key.
- `POST /v1/compute/net-pay`
  ```json
  {"batch_uid": "...", "key_version_uid": "...",
   "lines": [{"line_ref": "1", "ciphertext_b64": "..."}]}
  ```
  ->
  ```json
  {"lines": [{"line_ref": "1", "net_pay_ct_b64": "...", "bytes": 0, "duration_ms": 0}],
   "aggregate": {"ciphertext_b64": "...", "bytes": 0, "duration_ms": 0},
   "engine": "...", "key_version_uid": "...", "total_duration_ms": 0,
   "operations": {...}}
  ```
  Rejects a `key_version_uid` that is not the one it loaded.

## 8. Decryption service API (`services/decryption-service`, port 8003)

- `GET /health`
- `GET /v1/keys/active` -> `{key_version_uid, params_b64, public_key_b64,
  context_fingerprint, public_key_fingerprint, packing_version, params}`
- `GET /v1/keys/evaluation` -> the above plus `relin_keys_b64`,
  `galois_keys_b64`. Never `secret_key_b64`.
- `POST /v1/keys/rotate` -> new active version, previous marked `retired` and
  retained so historical batches stay decryptable.
- `POST /v1/batches/decrypt` -- the full evidence bundle: batch metadata,
  `ciphertext_hash`, `signed_control_total`, the HR signature and signer public
  key, every line ciphertext and the aggregate ciphertext. The service
  independently (a) recomputes the ciphertext hash, (b) verifies the signature,
  (c) checks the key version, and only then decrypts the aggregate and compares
  it with the signed control total. Mismatch beyond tolerance -> reject.
- `GET /v1/batches/<uid>/payslips`, `GET /v1/batches/<uid>/statutory`
- `POST /v1/batches/<uid>/release` -> submits the payment file to the bank
  simulator and returns the bank reference.

**There is no endpoint that returns the secret key.** `tests/test_key_custody.py`
enumerates the URL map and asserts this.

## 9. SEAL interoperability decision

The report names TenSEAL for the server tier. TenSEAL publishes Linux and macOS
wheels only, and its `CKKSVector` serialisation is a TenSEAL protobuf envelope
rather than raw SEAL, so a node-seal ciphertext cannot be handed to it
directly in any case.

This build therefore uses **one Microsoft SEAL implementation in every tier**:
`node-seal` (the WebAssembly build of Microsoft SEAL 4.1) in the browser, and
the same library behind `services/sealbridge` for the server-side evaluator and
the decryption boundary, driven from Flask over a line-delimited JSON stdio
channel. Ciphertext therefore moves between tiers in SEAL's native
serialisation with no re-encoding, which is the smallest honest bridge that
preserves browser encryption, server-only evaluation and bank-only decryption.

`services/he-engine/app/backends/tenseal_backend.py` holds the TenSEAL
implementation for Linux deployments; `tests/interop/` exercises it and skips
with a printed reason where TenSEAL cannot be imported. See
`docs/security-architecture.md` and `docs/limitations.md`.

## 10. Conventions

- Python: 3.11+, `from __future__ import annotations`, type hints on public
  functions, `ruff` clean, 4-space indent, double quotes.
- Money crosses any boundary as a decimal **string**; never a float.
- Every state-changing endpoint writes an audit entry via `app.audit.record`.
- Every service reads configuration from the environment with no defaults for
  secrets.
- Tests: `pytest`, fixtures in `services/api/tests/conftest.py`.
- Frontend: React 19, TypeScript strict, Vite, no CSS framework beyond the
  ported design system in `frontend/src/styles/`.
