/**
 * Canonical CKKS parameters for the AwanaSecure payroll prototype.
 *
 * These values are fixed by Table 2.5 of the corrected report and must be
 * identical in the browser (node-seal), the HE processing engine and the
 * Finance Decryption Service. Any divergence is a hard error rather than a
 * silent fallback, because a mismatched context produces ciphertext that the
 * decryption boundary cannot reconcile.
 */
export const CKKS_PARAMS = Object.freeze({
  scheme: "CKKS",
  polyModulusDegree: 8192,
  coeffModulusBits: Object.freeze([60, 40, 40, 60]),
  scaleBits: 40,
  securityLevel: 128,
});

/**
 * Slot layout for one employee inside a single packed ciphertext.
 *
 * Section 4.5.1 of the report requires every salary component for an employee
 * to live in the slots of one CKKS vector rather than in one ciphertext per
 * component. Sixteen slots is the smallest power of two that holds the payroll
 * components of Table 2.1, which keeps the rotate-and-add reduction to
 * log2(16) = 4 rotations.
 */
export const BLOCK_SIZE = 16;

export const SLOT_LAYOUT = Object.freeze({
  basic: 0,
  allowance: 1,
  bonus: 2,
  overtimePay: 3,
  claim: 4,
  unpaidLeaveDeduction: 5,
  employeeEpf: 6,
  employeeSocso: 7,
  employeeEis: 8,
  pcb: 9,
  zakat: 10,
  otherDeduction: 11,
  employerEpf: 12,
  employerSocso: 13,
  employerEis: 14,
  hrdfLevy: 15,
});

/** Component order, index i of this array is slot i. */
export const SLOT_ORDER = Object.freeze(
  Object.entries(SLOT_LAYOUT)
    .sort((a, b) => a[1] - b[1])
    .map(([name]) => name),
);

/**
 * Net pay = earnings - employee deductions.
 *
 * Employer contributions (slots 12..15) carry weight 0: they are an employer
 * cost, not a deduction from the employee, so they must not move net pay.
 * Multiplying the packed ciphertext by this plaintext mask is the "scalar
 * multiplication" of FR7; the negative entries provide the subtraction.
 */
export const NET_PAY_WEIGHTS = Object.freeze([
  1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1, 0, 0, 0, 0,
]);

/** Rotation steps needed to fold a 16-slot block into slot 0. */
export const ROTATION_STEPS = Object.freeze([1, 2, 4, 8]);

/** The packing/circuit revision recorded on every batch for reproducibility. */
export const PACKING_VERSION = "ckks-8192-block16-v1";

export function assertCanonicalParams(params) {
  const p = params ?? {};
  const problems = [];
  if (p.polyModulusDegree !== CKKS_PARAMS.polyModulusDegree) {
    problems.push(
      `polyModulusDegree ${p.polyModulusDegree} != ${CKKS_PARAMS.polyModulusDegree}`,
    );
  }
  const bits = Array.from(p.coeffModulusBits ?? []);
  if (bits.join(",") !== CKKS_PARAMS.coeffModulusBits.join(",")) {
    problems.push(
      `coeffModulusBits [${bits}] != [${CKKS_PARAMS.coeffModulusBits}]`,
    );
  }
  if (p.scaleBits !== CKKS_PARAMS.scaleBits) {
    problems.push(`scaleBits ${p.scaleBits} != ${CKKS_PARAMS.scaleBits}`);
  }
  if (problems.length > 0) {
    throw new Error(`CKKS parameter mismatch: ${problems.join("; ")}`);
  }
}
