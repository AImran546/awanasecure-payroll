# AwanaSecure Payroll

A role-based HR payroll system demonstrator for the final-year project
**Homomorphic-Encryption-Based HR Salary Calculation System**.

The interface translates the FYP1 requirement and design chapters into an
interactive PSM2 demonstrator for a Malaysian SME. It uses synthetic data only.

## Implemented scope

- Seven user roles with separate navigation and responsibilities
- Employee record management without a plaintext salary column
- Persistent employee, attendance, leave, claim and overtime workflow metadata
- HR Maker and HR Checker separation of duties
- Editable payroll inputs with traceable Malaysian statutory calculations
- EPF, SOCSO, EIS, PCB estimate/manual override, zakat, HRDF and employer cost
- Real packed CKKS encryption and homomorphic arithmetic using Microsoft SEAL
- Finance Maker and Finance Checker approvals using a signed control total
- Isolated Bank Portal for decryption, payment release and payslips
- Downloadable PDF payslips and batch summary plus CSV registers
- D1-backed audit history and functional void-and-replace controls
- CKKS hashes, size, timing and numerical-error evidence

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

## Security and statutory boundary

This remains an FYP demonstrator and must use synthetic data only.

- Microsoft SEAL 4.1.2 performs real CKKS key generation, encryption,
  multiplication, rotations, addition and verification in the browser.
- The D1 database stores workflow metadata, audit records and CKKS proof
  hashes/measurements. The API rejects common plaintext salary keys.
- The role selector demonstrates maker-checker behavior; the deployed Sites
  access policy supplies the outer private-site authentication boundary.
- EPF follows the October 2025 Third Schedule wage bands used by this case
  study. SOCSO and EIS use the RM6,000 ceiling and assumed-wage bands.
- PCB is a transparent YA 2025 estimate with a manual override, not an official
  LHDN e-PCB/MTD engine. Validate production payroll using current agency
  schedules and approved payroll software.
- A production deployment would put secret-key custody in a physically
  separate Bank Portal/HSM service and enforce organization identity and
  authorization server-side.

## Local development

Requires Node.js 22.13 or newer.

```bash
npm install
npm run dev
npm run build
npm test
```

`npm test` includes statutory calculation checks and a real packed CKKS
correctness test with a one-sen error limit.
