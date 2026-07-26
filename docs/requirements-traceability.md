# Requirements traceability

Every functional and non-functional requirement from Tables 4.2 and 4.3 of the
corrected report, mapped to the code that implements it and the test that proves
it.

Where a requirement is only partly satisfied, the row says so and links to
[`limitations.md`](limitations.md) rather than claiming completion.

Test counts at the time of writing: **121 passed and 1 xfailed**
(`pytest tests/`), **16 passed** for the HE engine in isolation, and
**7 passed** for Microsoft SEAL (`npm test` in `services/sealbridge`) — 144
tests. The `xfail` is a genuine hardening gap found by the boundary suite and
recorded in [`limitations.md`](limitations.md) §2, not a skipped test.
Benchmarks for 10, 50 and 100 employees are in
[`../bench/results/baseline/benchmark.md`](../bench/results/baseline/benchmark.md).

---

## Functional requirements

### FR1 — Authentication and RBAC

*The system shall authenticate users, enforce role-based access for the seven
defined roles, and allow the System Administrator to manage users, role
assignments, key-version metadata and system configuration without accessing the
CKKS secret key.*

| Aspect | Implementation | Verified by |
|---|---|---|
| Seven roles of Table 4.1 | `services/api/app/models.py` (`RoleCode`), migration `b2c1a90f4d77` seeds them as reference data | `TestAuthentication::test_every_table_4_1_role_authenticates_with_its_own_role` |
| Hashed passwords | `app/security.py` — Argon2id, `time_cost=3`, `memory_cost=64 MiB` | `TestAuthentication` |
| Expiring JWT access + refresh | `app/config.py`, `app/security.py::issue_tokens`; HttpOnly, `SameSite=Strict`, CSRF-protected cookies | `TestAuthentication::test_unauthenticated_access_is_refused`, `test_forged_token_is_refused` |
| Refresh rotation and reuse detection | `blueprints/auth.py` `/refresh` — revokes the whole family on reuse | `frontend/src/lib/api.ts` drives it; `RefreshToken` model |
| Disabled-user checks | `app/security.py::load_user` raises on `active = False`; disabling revokes sessions | `TestAuthorisation::test_disabled_account_loses_access` |
| Server-side permission checks | `@require_roles(...)` on 54 of 65 operations, exported as `x-required-roles` in `docs/api/openapi.yaml` | `TestAuthorisation::test_role_is_refused` (11-case matrix) |
| Navigation hiding is *not* authorisation | `frontend/src/App.tsx::RequireRole` is documented as cosmetic | the matrix above calls the API directly, bypassing the UI |
| Administrator has no key access | No route returns key material; `app/services/keys.py::assert_no_secret_material` refuses it | `TestKeyCustody::test_no_published_endpoint_returns_key_material` |
| Rate limiting and safe errors | Flask-Limiter; identical response for unknown user and wrong password | `test_wrong_password_and_unknown_user_are_indistinguishable`, `tests/test_zz_rate_limiting.py` |
| Account lockout | `MAX_LOGIN_FAILURES` / `LOCKOUT_MINUTES` in `blueprints/auth.py` | `test_account_lockout_survives_the_correct_password` |

> The brief lists **Bank Admin** as the seventh role; Table 4.1 lists **Finance
> Approver**. Table 4.1 wins per the stated source-of-truth order, and the bank
> operator exists as a separate identity in the simulator, outside the company
> trust boundary — which is what Figure 4.2 requires of the external bank.

### FR2 — Employee management

| Aspect | Implementation | Verified by |
|---|---|---|
| CRUD with validation | `blueprints/employees.py`, `app/schemas.py` (pydantic, `extra="forbid"`) | `TestAuthorisation`, end-to-end roster creation in `tests/harness/walkthrough.py` |
| NRIC / department / position validation | `EmployeeCreate` in `app/schemas.py` | frontend `pattern` plus server-side schema |
| Soft deactivation | `Employee.active` + `deactivated_at`; history preserved | `EmployeesPage`, `POST /employees/{id}/deactivate` |
| **No plaintext salary column** | `models.py::Employee` has none | `TestDatabaseHasNoPlaintextSalary::test_no_numeric_salary_column_exists` |
| Encrypted bank account | `bank_account_ct BYTEA`, AES-256-GCM via `awana_common.envelope`, only `last4` displayed | reveal requires a step-up nonce and is audited |

### FR3 — Operational inputs

| Aspect | Implementation | Verified by |
|---|---|---|
| Attendance, leave, claim, overtime | Four normalised tables; one registry-driven blueprint in `blueprints/operational.py` | `OperationalPage`, walkthrough seeding |
| draft / submitted / approved / rejected | `InputStatus`, `CHECK` constraints per table | `TestOperationalGate` |
| Manager comments and timestamps | `manager_comment`, `submitted_at`, `decided_at`, `decided_by_user_id` | `settle_period_inputs` in the harness |
| Audit records | `audit.record(...)` on every submit, approve and reject | `TestAuditIntegrity` |
| Submitter != decider | enforced in `_decide` | `blueprints/operational.py` |
| **Payroll blocked until inputs are approved** | `period_readiness()`, called by `POST /payroll/batches` | `TestOperationalGate::test_payroll_is_blocked_while_inputs_are_pending` |

### FR4 — Payroll batch and salary components

| Aspect | Implementation | Verified by |
|---|---|---|
| Batch creation | `POST /api/v1/payroll/batches`; binds the active key version | end-to-end suite |
| All Table 2.1 components | 16-slot layout: basic, allowance, bonus, overtime, claim, unpaid leave, PCB, EPF, SOCSO, EIS, zakat, other deduction, and four employer contributions | `test_slot_components_reproduce_net_pay` |
| Employer contributions kept separate | slots 12–15 carry weight 0 in the net-pay mask | `test_employer_slots_carry_no_weight` |
| Traceable calculation | `PayrollCalculation.trace` records the formula used for each figure | `tests/test_payroll_calculations.py` (30 tests) |

### FR5 — Client-side encryption

| Aspect | Implementation | Verified by |
|---|---|---|
| Browser CKKS with node-seal | `frontend/src/lib/ckks.ts::BrowserEncryptor` | `services/sealbridge/test/ckks.test.mjs`; the headless client performs the identical operation in every e2e run |
| Encrypted **before** transmission | `VerifyAndSignPage` encrypts, then posts ciphertext | `test_no_row_anywhere_holds_a_decrypted_net_pay` |
| Plaintext cleared after signing | `DraftContext::clear()` overwrites fields and drops the array; the UI shows it | visible confirmation panel; `handedToChecker` gating |
| No local persistence | Draft lives only in React state — no storage API is used anywhere in `frontend/src` | grep-able absence; documented in `DraftContext` |
| Memory-zeroisation honesty | Stated in `DraftContext`, the Security Centre page and `limitations.md` | — |

### FR6 — Verification and sign-off

| Aspect | Implementation | Verified by |
|---|---|---|
| Checker re-authenticates | `StepUpDialog` → `POST /auth/step-up`; nonce single-use, time-boxed, bound to user + action + batch | `TestStepUp` |
| Source-document confirmation | Two mandatory confirmations before the dialog will submit | `VerifyAndSignPage` |
| Checker != Maker | schema `CHECK`, workflow guard, and a UI refusal | `TestSegregationOfDuties::test_the_maker_cannot_sign_their_own_batch` |
| Real signature | ECDSA P-256 over the canonical payload, key unwrapped in the browser under a never-transmitted passphrase | `TestSigningKeyCustody`, `TestTamperRejection::test_a_forged_signature_is_refused` |
| Encryption on sign-off | one transaction: encrypt, hash, sign, submit, compute | `TestCompleteWorkflow` |

### FR7 — Homomorphic computation

| Aspect | Implementation | Verified by |
|---|---|---|
| Net pay on ciphertext | `services/sealbridge/src/ckks.mjs::evaluateNetPay` — one `multiplyPlain`, one `rescale`, four `rotateVector`, four `addInplace` | `ckks.test.mjs::round-trips browser encryption -> server evaluation -> bank decryption` |
| Additions, subtractions, scalar multiplications only | the ±1/0 mask supplies subtraction; no multiplication of two ciphertexts | `services/he-engine/app/engine.py` |
| Without decryption | the engine's bridge runs with `allow_secret_key=False` | `TestKeyCustody::test_he_engine_reports_no_decrypt_capability` |
| Encrypted batch aggregate | `addCiphertexts` sums every line's net-pay ciphertext | `test_aggregates_net_pay_across_a_batch_without_decrypting` |
| Evidence recorded | `he_computation` row with timings, sizes and an operation count | `TestDatabaseAfterTheRun::test_the_he_computation_was_recorded` |

### FR8 — Approval workflow

| Aspect | Implementation | Verified by |
|---|---|---|
| Transactional state machine | `services/api/app/workflow.py` — one declarative transition table | `TestReplayAndOutOfOrder` |
| Full path | draft → pending_hr_check → signed → computed → pending_finance_maker → pending_finance_checker → pending_finance_approver → approved_for_release → decrypted → paid | `TestCompleteWorkflow::test_every_stage_is_timestamped` |
| Segregation of duties | five distinct users required | `test_five_distinct_people_touched_the_batch` |
| Rejection paths | from each Finance stage, comment mandatory | `FinancePage`, workflow table |
| Signed batches immutable | database triggers on `payroll_batch` and `payroll_line` | `TestSignedBatchIsImmutable` (3 tests) |
| Void-and-replace | original preserved with ciphertext and signatures; linked both ways | `TestVoidAndReplace` (2 tests) |
| Complete audit history | hash-chained `audit_log`; `GET /payroll/batches/{uid}/timeline` | `TestAuditIntegrity` |

### FR9 — Finance review

| Aspect | Implementation | Verified by |
|---|---|---|
| Aggregate and metadata only | `batch_summary(audience="finance")` returns period, count, budget, control total, ciphertext hash, signature status, document metadata | `TestFinanceSeesOnlyAggregates::test_review_payload_carries_no_per_employee_figure` (structural leaf comparison, not substring matching) |
| Signature re-verified on every review | `verify_batch_signature` runs per `/review` call | `test_review_carries_the_evidence_it_should` |
| Never individual salary | Finance roles are refused the employee register and the payslip report | `test_finance_cannot_see_an_employee_roster`, `test_finance_cannot_open_the_payslip_report` |
| Finance Maker != Finance Checker | schema `CHECK` + workflow guard | `test_finance_maker_and_checker_are_different_users` |

### FR10 — Decryption and release

| Aspect | Implementation | Verified by |
|---|---|---|
| Decryption only inside the boundary | `services/decryption-service` is the sole secret-key holder | `TestKeyCustody` (6 tests) |
| Independent re-verification first | hash recomputed, signature verified, key version and packing version checked *before* the key is unsealed | `TestEvidenceIsCheckedBeforeTheKeyIsUsed` (10 tests, each breaking exactly one thing) |
| Reconciliation against the control total | `app/reconcile.py`; mismatch rejects the batch and records the event | `TestCompleteWorkflow::test_reconciliation_matched` |
| Simulated payment release | `services/bank-sim` issues `MYBK-YYYYMMDD-XXXXXXXX` | `test_payment_reference_is_immutable_and_timestamped` |
| Immutable reference + timestamp | idempotent per batch; a second release returns the same reference | `TestDuplicateSubmission::test_releasing_twice_returns_the_same_reference`, `TestIdempotency` |

### FR11 — Reporting

| Aspect | Implementation | Verified by |
|---|---|---|
| Application-side metadata summaries | `blueprints/reports.py` — batch status, headcount, timestamps, payment references | `TestReports::test_batch_status_summary_is_metadata_only` |
| Bank-side payslips | produced inside the decryption boundary from decrypted components | `TestAccuracyAgainstBaseline::test_every_component_survives_the_round_trip` |
| Payroll register | `GET /reports/batches/{uid}/payroll-register`, gated on `paid` | `test_payroll_register_is_available_after_payment` |
| EPF / SOCSO / EIS / PCB export | `GET /reports/batches/{uid}/statutory` | `test_statutory_export_covers_every_employee` |
| Delivered only after payment | report §4.4.5 — the API refuses until `status = paid` | `TestReports` |

### FR12 — Payment status

Table 4.2 of the corrected report carries a twelfth requirement that the brief's
FR1–FR11 list folds into FR10.

| Aspect | Implementation | Verified by |
|---|---|---|
| Only the approved file is submitted | release requires status `decrypted` | `test_release_cannot_precede_decryption` |
| Batch id, amount, reference, status, timestamp stored | `payment_status` table | `TestReports::test_payments_report_lists_the_bank_reference` |
| Failed payments resolvable | the bank simulator can be forced to fail; the status is recorded | `services/bank-sim` |
| Payslips only after successful payment | gated on `paid` | `TestReports` |

---

## Non-functional requirements

### NFR1 — Security

*Plaintext salary shall never reach the application server, database or HE
engine; the CKKS secret key shall reside only within the internal Finance
Decryption Service.*

| Evidence | Where |
|---|---|
| No plaintext salary column exists | `test_no_numeric_salary_column_exists` |
| Only four plaintext money columns, all authorised | `test_the_only_plaintext_money_columns_are_authorised` |
| Payroll lines hold ciphertext of the expected size | `test_payroll_lines_hold_ciphertext_only` (>100 KiB each) |
| Ciphertext is not readable structured data | `test_ciphertext_is_not_readable_structured_data` |
| **No decrypted net pay anywhere in the database** | `test_no_row_anywhere_holds_a_decrypted_net_pay` — sweeps every text, numeric and JSONB column of every table |
| Audit log carries no salary or credential | `test_audit_log_records_no_salary_or_credential` |
| Secret key confined to one service | `TestKeyCustody` (6 tests) |
| API log redaction | `services/api/app/factory.py::redact` |

### NFR2 — Confidentiality

*Data protected at rest, in transit and in use.*

| State | Control | Limitation |
|---|---|---|
| At rest | CKKS ciphertext in BYTEA; bank accounts AES-256-GCM; secret key sealed under `BANK_KEK` | KEK is an environment variable, not an HSM |
| In transit | HttpOnly + `SameSite=Strict` cookies, CSRF header, service tokens | plain HTTP on loopback in development; `COOKIE_SECURE=1` for TLS |
| **In use** | the homomorphic circuit never decrypts | — |

### NFR3 — Integrity

| Aspect | Implementation | Verified by |
|---|---|---|
| Signed ciphertext hash | ECDSA P-256 over a canonical payload binding the hash | `TestTamperRejection` (2 tests) |
| Void-and-replace only | database triggers reject edits to a signed batch | `TestSignedBatchIsImmutable` |
| Append-only audit log | hash chain + PostgreSQL triggers on UPDATE/DELETE/TRUNCATE | `TestAuditIntegrity::test_database_refuses_to_rewrite_history` |
| Chain verification | `GET /admin/audit/verify` recomputes every entry | `test_chain_verifies` |

### NFR4 — Performance

*Homomorphic payroll computation shall complete within an acceptable time for
10–100 employees.*

Measured on Windows 11, 12 logical CPUs — see
[`benchmark.md`](../bench/results/baseline/benchmark.md):

| Employees | Client encryption | HE evaluation | Decryption + reconciliation | Total workflow |
|---:|---:|---:|---:|---:|
| 10 | 445 ms | 482 ms | 957 ms | 3.7 s |
| 50 | 2,061 ms | 2,240 ms | 1,904 ms | 10.2 s |
| 100 | 4,132 ms | 4,609 ms | 3,089 ms | 18.5 s |

Scaling is linear in employee count, as expected: the circuit is per-line and the
aggregate is a single pass of ciphertext additions.

### NFR5 — Accuracy

*Decrypted results shall match the plaintext baseline within an absolute error
below RM0.005 before rounding, and match exactly after rounding to two decimals.*

| Employees | Max absolute error (payslip) | Aggregate error (pre-rounding) | Exact after rounding |
|---:|---:|---:|:---:|
| 10 | RM0.00000000 | RM0.000019 | yes |
| 50 | RM0.00000000 | RM0.000093 | yes |
| 100 | RM0.00000000 | RM0.000187 | yes |

The payslip figure is measured after the decryption service rounds to the sen —
that is the number an employee is paid. The aggregate column shows the raw CKKS
approximation error, three orders of magnitude inside the RM0.005 limit.

Enforced by `TestAccuracyAgainstBaseline::test_every_payslip_matches_to_the_sen`,
which asserts both the relative tolerance (`tolerance_for`) and exact equality
after rounding, and by the reconciliation check inside the decryption service on
every real run.

### NFR6 — Usability

*The portals shall present a clear maker–checker–approver workflow to
non-technical HR and Finance staff.*

| Aspect | Implementation |
|---|---|
| Lifecycle always visible | `Lifecycle` component drives the seven-stage strip from the real status |
| Trust boundary shown | a coloured strip states whether the current screen is inside the plaintext boundary |
| Role-appropriate navigation | `Shell.tsx` filters by role; the server still enforces it |
| Plain-language errors | `{"error": {"code", "message"}}` rendered as a banner, never a stack trace |
| Progress during long operations | encryption stages announced through `aria-live` |
| Accessibility | `<label for>`, `<th scope>`, keyboard-reachable dialogs, focus-visible outlines, `prefers-reduced-motion` |
| Responsive | verified at 360 px, 900 px and desktop widths via CSS breakpoints |

Not audited with axe or Lighthouse, and not covered by browser-driven tests — see
[`limitations.md`](limitations.md) §6.

---

## Cross-cutting requirements from the brief

| Requirement | Status |
|---|---|
| Docker Compose + service Dockerfiles | Written and shipped; **not executed** — virtualisation unavailable ([`limitations.md`](limitations.md) §1) |
| PostgreSQL migrations | Alembic, two revisions; `scripts/migrate.py` runs both databases |
| Synthetic seeds | `scripts/seed.py` — 7 users, N employees, a period of approved inputs |
| OpenAPI specification | `docs/api/openapi.yaml`, generated from the live route map |
| Benchmarks 10/50/100 | `bench/run_benchmark.py`, JSON + Markdown artefacts |
| No hardcoded secrets | every secret is `_require(...)` from the environment; `scripts/generate_secrets.py` mints them |
| Complete `.env.example` | yes, with an explanatory comment per variable |
| Key rotation | documented and implemented; retired keys retained |
| node-seal ↔ server interop proof | `ckks.test.mjs` plus every e2e run |
| TenSEAL specifically | **not exercised** — see [`limitations.md`](limitations.md) §1 |
