import assert from "node:assert/strict";
import test from "node:test";
import {
  calculateAnnualTax,
  calculateBatch,
  calculateEpf,
  calculatePayroll,
  calculateSocsoEis,
} from "../app/lib/payroll.ts";
import { runCkksPayrollProof } from "../app/lib/he.ts";

const BASE_ROW = {
  id: 1,
  employee: "Test Employee",
  staffNo: "TEST-001",
  basic: 4_850,
  allowance: 450,
  bonus: 0,
  claim: 120,
  overtime15Hours: 12,
  overtime20Hours: 0,
  overtime30Hours: 0,
  unpaidLeaveDays: 0,
  pcbMode: "estimate",
  manualPcb: 0,
  zakat: 0,
  otherDeduction: 0,
  hrdfApplicable: true,
};

test("matches key KWSP Third Schedule wage-band examples", () => {
  assert.deepEqual(calculateEpf(3_250), { employee: 359, employer: 424 });
  assert.deepEqual(calculateEpf(5_000.01), {
    employee: 561,
    employer: 612,
  });
  assert.deepEqual(calculateEpf(20_000), {
    employee: 2_200,
    employer: 2_400,
  });
});

test("applies PERKESO assumed-wage bands and RM6,000 ceiling", () => {
  assert.deepEqual(calculateSocsoEis(2_450), {
    employeeSocso: 12.25,
    employerSocso: 42.85,
    employeeEis: 4.9,
    employerEis: 4.9,
  });
  assert.deepEqual(calculateSocsoEis(9_000), {
    employeeSocso: 29.75,
    employerSocso: 104.1,
    employeeEis: 11.9,
    employerEis: 11.9,
  });
});

test("uses YA 2025 progressive tax bands", () => {
  assert.equal(calculateAnnualTax(100_000), 9_400);
  assert.equal(calculateAnnualTax(35_000), 600);
});

test("provides a balanced payroll trace", () => {
  const result = calculatePayroll(BASE_ROW);
  assert.equal(result.overtimePay, 419.76);
  assert.equal(
    result.netPay,
    Math.round((result.grossPay - result.totalDeductions) * 100) / 100,
  );
  assert.equal(
    result.employerCost,
    Math.round((result.grossPay + result.employerContributions) * 100) / 100,
  );
});

test("runs actual packed CKKS arithmetic within one-sen tolerance", async () => {
  const rows = calculateBatch([
    BASE_ROW,
    {
      ...BASE_ROW,
      id: 2,
      staffNo: "TEST-002",
      employee: "Second Employee",
      basic: 6_800,
      allowance: 700,
      overtime15Hours: 0,
      overtime20Hours: 8,
      claim: 0,
    },
  ]);
  const proof = await runCkksPayrollProof(rows);
  assert.equal(proof.verified, true);
  assert.equal(proof.polyModulusDegree, 8192);
  assert.ok(proof.maxAbsoluteError < 0.01);
  assert.equal(proof.outputHash.length, 64);
  assert.ok(proof.outputCiphertextBytes > 100_000);
});
