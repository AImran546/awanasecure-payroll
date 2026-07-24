# AwanaSecure Payroll

A role-based HR payroll system demonstrator for the final-year project
**Homomorphic-Encryption-Based HR Salary Calculation System**.

The interface translates the FYP1 requirement and design chapters into an
interactive PSM2 demonstrator for a Malaysian SME. It uses synthetic data only.

## Demonstrated scope

- Seven user roles with separate navigation and responsibilities
- Employee record management without a plaintext salary column
- Attendance, leave, claim and overtime approval
- HR Maker and HR Checker separation of duties
- Payroll preparation, verification, signing and encryption state
- Finance Maker and Finance Checker approvals using a signed control total
- Isolated Bank Portal for decryption, payment release and payslips
- Reporting, append-only audit history and void-and-replace controls
- CKKS trust-boundary, parameter and salary-visibility views

## Demo access

Choose any role on the login page. Its username is filled automatically.

```text
Password: demo123
```

Suggested end-to-end walkthrough:

1. Sign in as **HR Maker** and submit the July 2026 payroll.
2. Sign out and enter as **HR Checker** to verify, sign and encrypt it.
3. Enter as **Finance Maker**, then **Finance Checker**, to complete approvals.
4. Enter as **Bank Admin** to decrypt, release payment and open payslips.

Use **Reset demonstration** in the sidebar to restore the initial state.

## Important implementation boundary

This version is an interactive web demonstrator. Role login, data and workflow
state are session-based, and CKKS ciphertext is represented through a clearly
labelled adapter state. It must not be used with real employee or payroll data.

The full PSM2 security implementation should replace that adapter with:

- `node-seal` CKKS encryption in the HR browser
- a separate Flask and TenSEAL computation service
- PostgreSQL `BYTEA` ciphertext persistence
- real server-side JWT authorization and digital signatures
- functional, accuracy and 10/50/100-employee performance benchmarks

## Local development

Requires Node.js 22.13 or newer.

```bash
npm install
npm run dev
npm run build
npm test
```
