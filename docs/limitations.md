# Development-only limitations

An honest inventory of what this prototype does not do, and what a production
deployment would need instead. Nothing here is described as a security control
that it is not.

---

## 1. Blocked by this machine: TenSEAL and Docker

The report specifies TenSEAL on the server tier and Docker Compose for the local
environment. Neither can run on the machine this prototype was built and verified
on, for one shared reason: **hardware virtualisation is disabled**, so the Docker
Linux engine and WSL2 both refuse to start.

Reproduce with `python scripts/environment_report.py`; the captured output is in
[`evidence/environment-report.md`](evidence/environment-report.md).

```console
$ docker info --format {{.ServerVersion}}
failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine;
check if the path is correct and if the daemon is running
exit status: 1

$ wsl -e uname -a
WSL2 is not supported with your current machine configuration.
Please enable the "Virtual Machine Platform" optional component and ensure
virtualization is enabled in the BIOS.
Error code: Wsl/Service/CreateInstance/CreateVm/HCS/HCS_E_HYPERV_NOT_INSTALLED

$ python -m pip index versions tenseal
ERROR: No matching distribution found for tenseal
exit status: 1

$ python -m pip download tenseal --no-deps --only-binary=:all: \
      --platform manylinux_2_17_x86_64 --python-version 3.10
Successfully downloaded tenseal          # tenseal-0.3.14-cp310-...manylinux...whl
```

The last two commands together are the point: TenSEAL exists, it simply has no
Windows wheel, and there is no Linux VM available to host one.

### What was done instead

| Requirement | Status |
|---|---|
| Docker Compose + service Dockerfiles | **Written, shipped and now executed** — in a GitHub Codespace, which is a Linux VM with Docker. All five images build and all six containers reach healthy. See "What running it actually found" below. |
| PostgreSQL | **Real, and used for every test and benchmark.** `scripts/local_postgres.py` provisions official PostgreSQL 17.10 binaries into `.localdb/` and runs a server on port 55432 with no admin rights and no container. |
| Server-side HE on Microsoft SEAL | **Real.** See §4 of the security architecture for the interoperability decision. |
| TenSEAL specifically | **Not exercised.** `services/he-engine/app/backends/tenseal_backend.py` exists for Linux deployments and is selected with `HE_BACKEND=tenseal`. It has not run here and is not claimed to work. |

If you have virtualisation available, `docker compose up --build` is the intended
path and `HE_BACKEND=tenseal` becomes testable.

### What running it actually found

Four defects that could not have surfaced on a machine without Docker. They are
recorded because "the Compose file was never executed" was a real gap, and this
is what was hiding in it:

1. **All three Python images failed to build.** Their `requirements.txt` begins
   with `-e ../common`, which pip resolves against the working directory rather
   than the requirements file. The Dockerfiles ran pip from `/app`, so the path
   pointed at a non-existent `/common`.
2. **The bank simulator crash-looped.** Adding `ProxyFix` had made it import
   `awana_common`, but that image deliberately carries no shared package — it
   sits outside the company trust boundary. The helper is now local to it.
3. **A fresh deployment could never start.** The decryption service returned 503
   whenever it could not read a key version, which on an unmigrated database
   means "not migrated yet". Compose waits for it to be healthy before starting
   dependents, so the schema could never be created. Connectivity and schema
   readiness are now separate signals.
4. **The SEAL worker would not start in the images.** They installed Node 20,
   which does not implement the finalised WebAssembly exception-handling
   proposal, so `--experimental-wasm-exnref` is a fatal "bad option" rather than
   a no-op. This was invisible locally, where Node 24 accepts the flag. The
   bridge now probes the runtime for what it supports, and the two images
   carrying a SEAL worker moved to Node 22.

After those fixes: five images build, six containers healthy, and a complete
payroll cycle runs end to end through the containerised services.

---

## 2. Cryptography and key custody

**The KEK lives in an environment variable.** `BANK_KEK` seals the CKKS secret
key at rest with AES-256-GCM, but the KEK itself is read from `.env`. Anyone who
can read that file and reach the decryption service's database can unseal the
key. Production custody belongs in an HSM or a managed KMS, with the decryption
service holding only a handle.

**No mutual TLS between services.** Service-to-service calls carry a shared
`SERVICE_TOKEN` in a header, compared with `hmac.compare_digest`. The report
specifies mutual TLS; a shared bearer is weaker because any service that holds it
can impersonate any other.

**Everything runs over plain HTTP on loopback.** Set `COOKIE_SECURE=1` and put a
TLS terminator in front for anything beyond a local demo. Cookies are already
`HttpOnly` and `SameSite=Strict`.

**JavaScript cannot zeroise memory.** Clearing the draft overwrites the numeric
fields it can reach and drops every reference, and nothing is ever written to
browser storage. Copies may still exist in the JavaScript heap until garbage
collection, and no browser API changes that. The claim made is "no persistence,
no plaintext on the wire, no plaintext on the server" — verified by tests — and
not "the memory is wiped".

**CKKS is approximate.** Decrypted values differ from the plaintext baseline by
roughly 1e-5 ringgit before rounding, and the error grows with batch size because
the aggregate is a sum of encrypted values. Measured at RM0.000019 for 10
employees and RM0.000187 for 100 — three orders of magnitude inside the NFR5
limit, but not exact arithmetic. Currency is exact only after the two-decimal
rounding the decryption service applies.

**Approval keys are generated server-side once.** The keypair is created on the
server during `POST /api/v1/auth/signing-key` and immediately wrapped under the
user's signing passphrase; the plaintext private key exists in that request's
memory. A stronger design generates it in the browser so the server never sees
it. What holds today is that the *stored* form is unusable without a passphrase
the server never receives.

**Signer identity is now bound to a registered key — with one residual risk.**

This was previously an `xfail`: the decryption service verified the HR Checker's
signature against the public key carried *in the evidence bundle*, which proves
the bundle is self-consistent but not that the key belongs to the person named
in `signer_user_id`. A caller holding `SERVICE_TOKEN` could sign with a key of
their own and be accepted.

It is fixed. `bank_authorised_signer` (migration `002_authorised_signers.sql`)
records which public key belongs to which signer. The API registers a signer's
key when they create or rotate it — an action that already requires
authenticating as that user and re-entering their password — and
`POST /v1/batches/decrypt` now refuses any key it cannot attribute, with
`unknown_signer` or `signer_key_mismatch`. Two tests demand this:
`test_a_substituted_signer_key_is_rejected` and
`test_an_unregistered_signer_is_rejected`.

**Residual risk:** a *fully compromised application API* could register a rogue
key, because the API is the source of signer identity. Removing that would
require the decryption service to have its own view of who the HR Checkers are —
a second identity store, which is a larger design change than this prototype
warrants. What the fix removes is the more likely attack: someone who reaches
the decryption service directly with a stolen service token but cannot
authenticate as a user.

A rotation revokes the previous row rather than overwriting it, so batches
signed under an earlier key stay attributable for the retention period. If the
decryption service's database is ever rebuilt, `scripts/register_signers.py`
repopulates the registry from the public keys already in the application
database; it reads no private key, passphrase or password.

---

## 3. The bank is simulated

`services/bank-sim` accepts a payment instruction, validates the reference and
total, and returns an immutable reference such as `MYBK-20260726-F6323590` with a
timestamp. It is idempotent per batch and can be forced to fail for testing.

**No money moves.** There is no real banking network, no ISO 20022 or PayNet
formatting, no settlement, and no reconciliation with a statement. The report
scopes the bank as an external endpoint that receives an approved payment file
and returns a status, and that is exactly what is modelled.

---

## 4. Payroll rules

**PCB is an estimate, not an LHDN MTD engine.** The monthly tax deduction is a
transparent YA 2025 computation: annualise the taxable wage, subtract the RM9,000
individual relief and EPF relief capped at RM4,000, run the remainder through the
published bands, divide by twelve. It ignores spouse and child relief, zakat
rebates, prior-year adjustments, the CP38 mechanism, and the official MTD
formula's own rounding conventions. Every payslip carries
`ruleset_version: my-statutory-2025.10`, and a manual override exists precisely
because a real payroll run must be able to use the employer's own figure.

**EPF, SOCSO and EIS follow one category each.** Malaysian citizen under 60 for
EPF; PERKESO first category under 60 for SOCSO and EIS. Non-citizens, employees
over 60, and voluntary higher contribution rates are not modelled.

**Synthetic data throughout.** Every employee, NRIC and bank account in the seed
and benchmark data is invented. No real person appears anywhere in this
repository.

---

## 5. Scope not implemented

- **No cross-device Maker → Checker handoff.** Both must use the same browser
  session, because the draft never leaves it. Supporting two machines would
  require encrypting the draft *to* the checker first; plaintext synchronisation
  was deliberately not added.
- **Supporting documents are metadata only.** `batch_document` records a
  filename, a SHA-256 and a size. There is no file storage, upload or virus
  scanning; Finance reviews the metadata, which is what FR9 asks for.
- **Payslips are not delivered to employees.** They are generated inside the
  decryption boundary and exposed to authorised roles. There is no employee
  self-service portal and no email delivery.
- **Statutory files are structured data, not agency formats.** The export carries
  the right per-employee figures but is not in KWSP, PERKESO or LHDN submission
  file layouts.
- **No password reset or account recovery flow.** An administrator sets a
  password. There is no email verification and no MFA beyond the step-up
  re-authentication on sensitive actions.
- **The legacy Cloudflare/D1 demonstrator is preserved but unused.** It sits in
  `legacy-preview/` for reference. It is the pre-correction prototype with the
  simulated controls the brief lists, and it is not part of the running system.

---

## 6. Testing gaps

- **No browser-driven UI tests.** The frontend is type-checked under TypeScript
  strict and builds clean, and the end-to-end suite drives the identical HTTP
  API through a headless client that performs real CKKS encryption and real ECDSA
  signing. What is *not* covered is the React rendering layer itself: no
  Playwright or Cypress run exists, so "the button is wired to the right call" is
  verified by reading, not by clicking.
- **Accessibility is by construction, not by audit.** Labelled controls, table
  scopes, `aria-live` on async status, keyboard-reachable dialogs, focus-visible
  styling and a 360 px responsive layout are implemented, but no axe or Lighthouse
  run is included.
- **The decryption-timeout path is configured, not forced.** Timeouts exist on
  every upstream call (`UPSTREAM_TIMEOUT_SECONDS`, `SealBridgeTimeout`) and the
  error mapping is tested, but no test artificially stalls the decryption service
  to observe the timeout firing.
- **Single-process concurrency only.** The audit chain uses a PostgreSQL advisory
  lock and batches use optimistic locking, so the design is concurrency-safe, but
  no load test proves it under parallel writers.
- **Rate-limit interaction with the suite.** `LOGIN_RATE_LIMIT` is raised to
  `300 per minute` in the local `.env` so the whole suite can run inside one
  window. `.env.example` ships `10 per minute`. The limiter itself is exercised in
  `tests/test_zz_rate_limiting.py`, which runs last because it deliberately
  exhausts the window.

---

## 7. What is genuinely production-grade in here

Stated so the honest list above is not read as a disclaimer covering everything:

- Salary really is encrypted in the browser and never reaches the server in
  plaintext.
- The server really does compute net pay on ciphertext, with no key that could
  decrypt it.
- The secret key really does exist in exactly one service.
- Signatures are real ECDSA over a canonical payload, verified three times by
  three components that each rebuild it independently.
- The audit chain is enforced by the database, not by the application.
- Segregation of duties is enforced by schema constraints, not by the UI.
