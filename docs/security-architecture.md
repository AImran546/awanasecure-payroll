# Security architecture

How AwanaSecure keeps salary confidential while it is being computed, where the
boundaries actually are, and what this prototype does **not** protect against.

Everything below describes code that runs. Where a control is simulated or
narrowed for a development environment, it says so in place rather than in a
footnote.

---

## 1. The property the whole design exists to provide

Conventional payroll encrypts data at rest and in transit, then decrypts it to
compute. That decryption is the exposure: for as long as the calculation runs, a
privileged operator, a compromised admin account or memory-scraping malware on
the application server can read every salary.

This system removes that window. Salary components are encrypted with CKKS in
the HR browser, the server computes net pay **on the ciphertext**, and only a
separate service — with its own database, its own credential and its own key
custody — can turn the result back into numbers.

> **Invariant.** A plaintext salary figure exists in exactly two places: the
> authorised HR browser during entry, and inside the Finance Decryption Service
> after an authorised decryption. Nowhere else — not the API process, not
> PostgreSQL, not the HE engine, not a log, not an error message, not a test
> fixture.

The one deliberate exception is `payroll_batch.signed_control_total`: a
batch-level aggregate, authorised by Table 4.9 of the report, needed so Finance
can approve against a budget without seeing anybody's pay. It is covered by the
HR Checker's signature, so it cannot be altered without detection.

---

## 2. Components and what each one holds

| Component | Directory | Port | CKKS key material | Sees plaintext salary |
|---|---|---|---|---|
| HR / Finance / Bank portals | `frontend/` | 5173 | context + **public key** | **Yes**, during entry only |
| Application API | `services/api/` | 8001 | **none** | Never |
| HE processing engine | `services/he-engine/` | 8002 | context + public + relinearisation + Galois | Never |
| Finance Decryption Service | `services/decryption-service/` | 8003 | **secret key**, sealed at rest | **Yes**, after authorisation |
| External bank simulator | `services/bank-sim/` | 8004 | **none** | Payment instruction only |
| PostgreSQL `awana_payroll` | — | 5432 | none | Never (BYTEA ciphertext) |
| PostgreSQL `awana_bank` | — | 5432 | sealed secret key | Decrypted payslips |
| SEAL worker | `services/sealbridge/` | stdio | whatever its parent grants | Only inside the decryption service |

The report calls the secret-key holder the **Finance Decryption Service**; the
project brief calls it the **Bank Portal**. They are the same component: a
separately running service that alone holds the CKKS secret key and performs
final decryption. The external bank in this design is a *further* boundary
outside it, holding no key at all, exactly as Figure 4.2 requires.

### Why the boundary is structural, not advisory

The separation is enforced by what each process is *given*, not by what its code
politely declines to do:

- **The API has no key material.** No configuration variable supplies it, and
  the decryption service exposes no endpoint that returns a secret key. There is
  nothing to misuse.
- **The HE engine cannot decrypt.** It drives the SEAL worker via
  `SealBridge(allow_secret_key=False, allow_keygen=False)`. The worker refuses
  secret key material *before SEAL ever sees it*, because the flag is a
  process-level argument fixed at spawn time — see
  `services/sealbridge/src/worker.mjs`.
- **The browser cannot decrypt.** `BrowserEncryptor` builds an `Encryptor` and
  never a `KeyGenerator` or `Decryptor`; the only key it receives is public.
- **The bank cannot decrypt.** It has no CKKS code path at all.
- **The decryption service has its own database credential.** In the Compose
  topology `awana_bank` is owned by a separate PostgreSQL role that the API's
  credential cannot connect to, so compromising the API does not yield the
  sealed key at rest.

`tests/test_security_boundaries.py::TestKeyCustody` sweeps every published
endpoint on the decryption service and fails if any response contains a field
matching `/secret|private/i`.

---

## 3. Data flow

```
  HR Maker browser                    HR Checker browser (same trusted session)
  ┌──────────────┐                    ┌──────────────────────────────────┐
  │ salary draft │  in-memory only    │ verify → CKKS encrypt → ECDSA    │
  │ (plaintext)  │ ─────────────────► │ sign → clear plaintext state     │
  └──────────────┘  employee ids only └───────────────┬──────────────────┘
                                                      │ ciphertext + signature
                                                      ▼
                                        ┌───────────────────────────┐
                                        │ Application API (8001)    │
                                        │ no keys, no plaintext     │
                                        │ stores BYTEA + hash       │
                                        └────┬──────────────────┬───┘
                       ciphertext only       │                  │ evidence bundle
                                             ▼                  ▼
                          ┌──────────────────────────┐  ┌──────────────────────────┐
                          │ HE engine (8002)         │  │ Finance Decryption (8003)│
                          │ mask-multiply, rotate,   │  │ SOLE secret key          │
                          │ add — never decrypts     │  │ re-verifies, decrypts,   │
                          └──────────────────────────┘  │ reconciles, payslips     │
                                                        └────────────┬─────────────┘
                                                                     │ payment file
                                                                     ▼
                                                        ┌──────────────────────────┐
                                                        │ External bank (8004)     │
                                                        │ no key, returns a ref    │
                                                        └──────────────────────────┘
```

### The pre-encryption handoff

The Maker's draft never reaches the server. `POST /submit-for-check` carries
`{"employee_ids": [...]}` and nothing else. The figures stay in `DraftContext` —
React state, never `localStorage`, `sessionStorage`, IndexedDB, a cookie or a
URL — until the Checker signs in *as a different person in the same browser
session* and encrypts them.

On success, `clear()` overwrites the numeric fields of every draft row, drops the
array, and tells the user it happened.

> **Honest limitation.** JavaScript cannot guarantee physical RAM zeroisation.
> Intermediate copies may persist in the heap until garbage collection, and no
> browser API changes that. What *is* verifiable — no persistence, no plaintext
> on the wire, no plaintext on the server, no plaintext in logs — is asserted by
> the test suite. The `Float64Array` and draft-field overwrites are a cheap
> reduction in exposure, not a guarantee.

Cross-device checking is not supported. Adding it would require encrypting the
draft *to* the checker first; plaintext synchronisation is deliberately absent.

---

## 4. Cryptography

### CKKS parameters (Table 2.5)

| Parameter | Value |
|---|---|
| Polynomial modulus degree | 8192 (4096 slots) |
| Coefficient modulus chain | [60, 40, 40, 60] bits |
| Global scale | 2^40 |
| Security level | 128-bit |
| Packing version | `ckks-8192-block16-v1` |

Defined once in `services/sealbridge/src/params.mjs` and mirrored in
`services/common/awana_common/slots.py` and `frontend/src/lib/ckks.ts`.

### Slot packing

One employee occupies a 16-slot block in a single ciphertext (report §4.5.1)
rather than one ciphertext per component:

```
0 basic          4 claim                  8  employeeEis      12 employerEpf
1 allowance      5 unpaidLeaveDeduction   9  pcb              13 employerSocso
2 bonus          6 employeeEpf            10 zakat            14 employerEis
3 overtimePay    7 employeeSocso          11 otherDeduction   15 hrdfLevy
```

### The homomorphic circuit (FR7)

Net pay is computed on ciphertext using only the three permitted operations:

1. **Scalar multiplication** by the plaintext mask
   `[1,1,1,1,1,-1,-1,-1,-1,-1,-1,-1,0,0,0,0]`. The `-1` entries are the
   subtraction; employer contributions carry weight `0` because they are an
   employer cost, not a deduction from the employee.
2. **Rescale**, bringing the scale back to about 2^40.
3. **Rotate-and-add** by 1, 2, 4, 8 — four rotations fold the 16-slot block so
   slot 0 holds net pay.
4. **Ciphertext addition** across every line, producing the encrypted batch
   aggregate.

No decryption occurs, and the process performing it holds no key that could.

### Statutory rules stay on the client

CKKS cannot evaluate comparisons or table lookups efficiently, so the EPF Third
Schedule bands, the PERKESO ceiling and the PCB brackets are resolved in the HR
browser *before* encryption — explicitly permitted by report §2.5.2. Only the
resulting monetary components are encrypted.

The rules are implemented twice on purpose: `frontend/src/lib/payroll.ts` is
authoritative, and `services/common/awana_common/payroll.py` is an independent
port used as the test oracle. Thirty unit tests pin the boundaries where the two
must agree.

### SEAL interoperability decision

The report names TenSEAL for the server tier. Two facts made a direct
node-seal → TenSEAL handoff impossible here:

1. **TenSEAL publishes Linux and macOS wheels only.** Reproduced in
   `docs/evidence/environment-report.md`: `pip index versions tenseal` fails on
   this host, while the same command with `--platform manylinux_2_17_x86_64`
   downloads `tenseal-0.3.14-cp310-...whl` successfully. The gap is platform
   support, not a typo.
2. **TenSEAL's serialisation is not raw SEAL.** A `CKKSVector` is a TenSEAL
   protobuf envelope that happens to contain SEAL ciphertexts, so a ciphertext
   produced by node-seal cannot be handed to `ts.ckks_vector_from` on any
   platform.

**Decision.** One Microsoft SEAL implementation in every tier: `node-seal`, the
official WebAssembly build of Microsoft SEAL 4.1, in the browser, and the same
library behind `services/sealbridge` for server-side evaluation and for the
decryption boundary, driven from Flask over a line-delimited JSON stdio channel.
Ciphertext therefore moves between tiers in SEAL's own serialisation with no
re-encoding — the smallest honest bridge that preserves browser encryption,
server-only evaluation, and decryption-service-only decryption.

`services/he-engine/app/backends/tenseal_backend.py` holds a TenSEAL
implementation for Linux deployments, selected with `HE_BACKEND=tenseal`. It is
**not exercised in this environment**, and its module docstring says so; do not
read its presence as a claim that it has been tested here.

### Approval signatures

ECDSA P-256 / SHA-256, signatures as raw 64-byte IEEE P1363. P-256 rather than
Ed25519 purely for reach: WebCrypto exposes P-256 everywhere, and the private key
has to be usable *in the signer's own browser* for the control to mean anything.

Custody is the point. The signer's private key is generated once, wrapped with
AES-256-GCM under a key derived by PBKDF2-HMAC-SHA256 (600 000 iterations) from a
**signing passphrase distinct from the login password and never transmitted**,
and only the wrapped blob plus the public key are stored. The server can verify a
signature but cannot produce one — which is what makes "signed by the HR Checker"
a statement about a person rather than about the server.

The canonical signed payload (build contract §5) binds the batch reference, the
period, the key version, the packing version, the employee list, the ciphertext
hash, the control total, the maker's identity, the signer's identity and the
step-up nonce. Rebinding any of those invalidates the signature.

**Verified three times**, each from first principles rather than by trusting the
previous check:

1. at submission, where the server recomputes the ciphertext hash from the bytes
   it received and rebuilds the canonical payload rather than trusting the
   client's copy;
2. before Finance approval, on every `/review` call;
3. inside the decryption service, before the secret key is unsealed — it
   recomputes the hash from the ciphertext *it* was given and verifies the
   signature against the signer's stored public key.

### Ciphertext hashing

`SHA-256("awanasecure/batch-ciphertext/v1" || Σ employee_id || len || ciphertext)`
in ascending employee order, with 8-byte big-endian length prefixes. The length
prefix is what stops an attacker shifting bytes between adjacent lines while
preserving the digest. Implemented identically in `awana_common/canonical.py` and
`frontend/src/lib/canonical.ts`.

### Key management and rotation

The decryption service generates the context and key set on first start, seals
the secret key with AES-256-GCM under `BANK_KEK`, and stores it in its own
database. It publishes:

- `GET /v1/keys/active` — parameters and **public key**, for the browser;
- `GET /v1/keys/evaluation` — the above plus relinearisation and Galois keys,
  for the HE engine.

There is no endpoint that returns the secret key.

**Rotation** (`POST /api/v1/admin/key-versions/rotate`, System Administrator):

1. The decryption service generates a new context and key pair.
2. The current version is marked `retired` with a `retired_at` timestamp. It is
   **kept**, because batches encrypted under it must stay decryptable for the
   seven-year retention period in report §2.5.3.
3. The application database records the new version's metadata; existing batches
   keep pointing at the version they were encrypted under.
4. A key event is written on both sides.

Every batch stores `key_version_id` and `packing_version`. The HE engine rejects
a request whose key version is not the one it loaded (`key_version_mismatch`),
and the decryption service rejects an unknown version or a packing-version
mismatch before touching any key.

---

## 5. Access control

Seven application roles (Table 4.1), plus a bank operator that exists only in the
simulator, outside the company boundary.

| Role | May do | Sees plaintext |
|---|---|---|
| System Administrator | users, roles, key-version metadata | no |
| HR Maker | employees, operational inputs, payroll entry | yes, before encryption |
| HR Checker | verify, encrypt, sign, void | yes, before encryption |
| HR Manager | decide operational inputs | operational inputs only |
| Finance Maker | first Finance review | aggregate + metadata |
| Finance Checker | second Finance approval | aggregate + metadata |
| Finance Approver | authorise decryption, release payment | authorised output only |

Authorisation is a server-side decision on every request: 54 of 65 operations
carry an explicit `@require_roles(...)`, recorded as `x-required-roles` in
`docs/api/openapi.yaml`. The remainder are login, refresh, logout and the public
health check. Navigation hiding in the React shell is cosmetic, and the guard
component says so in a comment.

**Segregation of duties** is enforced at three levels:

- database `CHECK` constraints (`maker_user_id <> checker_user_id`,
  `finance_maker_user_id <> finance_checker_user_id`);
- workflow guards in `services/api/app/workflow.py`;
- the Finance Approver must differ from both Finance reviewers.

**Step-up re-authentication** is mandatory before signing, before authorising
decryption, and before decryption itself. A nonce is single-use, time-boxed
(default 300 s), and bound to one user, one action and one batch, so it cannot be
replayed against a different batch or a different step.

---

## 6. Integrity and auditability

**Append-only audit chain.** Every entry commits to the previous entry's hash:
`SHA256("awanasecure/audit/v1" || canonical(prev_hash, seq, actor, action, ...))`.
Editing or removing a row breaks every hash after it, and
`GET /api/v1/admin/audit/verify` recomputes the whole chain and reports the first
break.

This does not rely on the application behaving. Migration `b2c1a90f4d77` installs
PostgreSQL triggers that raise on UPDATE, DELETE and TRUNCATE against
`audit_log`, so a compromised API credential still cannot rewrite history.
Concurrent appends are serialised with a transaction-scoped advisory lock, so two
requests cannot fork the chain.

Audit details are scrubbed before they are written: `FORBIDDEN_DETAIL_KEYS`
rejects any payload carrying a salary component or a credential, and floats are
pinned to three decimal places so the chain hash stays reproducible.

**Immutable signed batches.** Beyond `signed`, database triggers reject any
change to `ciphertext_hash`, `signed_control_total`, `key_version_id`, the period
or the packing version, and `payroll_line.packed_components_ct` is write-once.
Correction is void-and-replace: the original is preserved with its ciphertext and
signatures intact, and the replacement links back through `supersedes_batch_id` /
`superseded_by_batch_id`.

---

## 7. Threat model

| Threat | Control | Residual risk |
|---|---|---|
| Privileged operator on the application server reads salaries | The server never holds plaintext or a decryption key | They can read the batch aggregate and metadata |
| Application database is exfiltrated | Salary is CKKS ciphertext in BYTEA; bank accounts are AES-256-GCM sealed | The signed control total per batch is exposed by design |
| HE engine is compromised | Evaluation keys only; no `Decryptor` can be constructed | An attacker can corrupt results — caught by control-total reconciliation |
| API credential is stolen | No key material to steal; RBAC, step-up and signatures still apply | Metadata disclosure; workflow denial of service |
| Ciphertext tampered with in the database | Hash recomputed at submission, at Finance review, and inside the decryption service | — |
| Signature forgery | Private key never leaves the signer's browser; wrapped under a passphrase the server never receives | An attacker with both the passphrase and a live session could sign |
| A rogue single insider pushes payroll through | Five distinct people required; identity constraints in the schema | Collusion of five is out of scope |
| Replay of an approval | Single-use step-up nonces bound to user, action and batch; the nonce is inside the signed payload | — |
| Brute-forced credentials | Argon2id, rate limiting, lockout after N failures, uniform error responses | — |
| Audit tampering | Hash chain plus database triggers | A DB superuser could drop the triggers — visible as a schema change |
| Salary leaking into logs | Redaction filter in the API, audit key allowlist, and a fixed sentence from the decryption service on unhandled errors | — |

**Out of scope.** Compromise of the HR workstation, malicious browser extensions
in the HR session, side-channel attacks on SEAL, and coercion of the Finance
Approver.

---

## 8. Development-only posture

These are development defaults, not production security. The full list, with what
production would require instead, is in [`docs/limitations.md`](limitations.md).

- **HTTP on loopback.** The report specifies TLS between every tier. Cookies
  become `Secure` with `COOKIE_SECURE=1`; nothing else changes.
- **`BANK_KEK` in an environment variable.** Production custody belongs in an HSM
  or KMS.
- **A shared `SERVICE_TOKEN`** stands in for mutual TLS between services.
- **The bank is simulated.** No money moves.
- **In-memory rate-limit storage.** Single-process only; point
  `RATE_LIMIT_STORAGE_URI` at Redis for a real deployment.
- **`LOGIN_RATE_LIMIT` is relaxed in the local `.env`** so the suite can run
  repeatedly; the committed `.env.example` ships the stricter `10 per minute`.

---

## 9. Where to verify each claim

| Claim | Evidence |
|---|---|
| Secret key never leaves the decryption service | `tests/test_security_boundaries.py::TestKeyCustody` |
| No plaintext salary in PostgreSQL | `TestDatabaseHasNoPlaintextSalary`, `test_no_row_anywhere_holds_a_decrypted_net_pay` |
| Ciphertext-only evaluation is correct | `services/sealbridge/test/ckks.test.mjs`, `bench/results/baseline/benchmark.md` |
| Wrong key and tampered ciphertext are rejected | `ckks.test.mjs`, `TestTamperRejection` |
| Server-side RBAC on every endpoint | `TestAuthorisation` (11-case matrix), `docs/api/openapi.yaml` |
| Maker != Checker, Finance Maker != Checker | `TestCompleteWorkflow`, `TestSegregationOfDuties`, schema `CHECK` constraints |
| Audit chain is tamper-evident | `TestAuditIntegrity` |
| Signed batches are immutable | `TestSignedBatchIsImmutable` |
| Void-and-replace preserves the original | `TestVoidAndReplace` |
| Accuracy within NFR5 | `TestAccuracyAgainstBaseline`, benchmark artefacts |
| TenSEAL unavailability | `docs/evidence/environment-report.md` |
