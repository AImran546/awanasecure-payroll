/**
 * Malaysian statutory payroll rules -- the authoritative implementation.
 *
 * This runs on the trusted HR client, before encryption. The report allows it
 * (section 2.5.2): CKKS cannot evaluate the comparisons and schedule lookups
 * these rules need, so the brackets are resolved here and only the resulting
 * monetary components are encrypted.
 *
 * services/common/awana_common/payroll.py is an independent port used as the
 * test oracle. The two agreeing is the point -- do not make one import the
 * other. tests/test_payroll_calculations.py pins the shared behaviour.
 */

export const RULESET_VERSION = "my-statutory-2025.10";

export const CALCULATION_BASIS = {
  version: RULESET_VERSION,
  epf: "KWSP Third Schedule effective 1 October 2025 (citizen, under 60)",
  socsoEis: "PERKESO first category, RM6,000 wage ceiling effective 1 October 2024",
  pcb: "Transparent YA 2025 estimate with individual and EPF relief; manual override available",
  overtime: "Employment Act 1955 ordinary-rate divisor of 26 days and 8 hours per day",
  hrdf: "HRD Corp levy of 1% of EPF wage where the employer is registered",
} as const;

export interface PayrollInput {
  employeeId: number;
  employeeNo: string;
  employeeName: string;
  basic: number;
  allowance: number;
  bonus: number;
  claim: number;
  overtimeHours15: number;
  overtimeHours20: number;
  overtimeHours30: number;
  unpaidLeaveDays: number;
  pcbMode: "estimate" | "manual";
  manualPcb: number;
  zakat: number;
  otherDeduction: number;
  hrdfApplicable: boolean;
}

export interface PayrollCalculation extends PayrollInput {
  hourlyRate: number;
  overtimePay: number;
  unpaidLeaveDeduction: number;
  grossPay: number;
  epfWage: number;
  socsoWage: number;
  taxableWage: number;
  employeeEpf: number;
  employerEpf: number;
  employeeSocso: number;
  employerSocso: number;
  employeeEis: number;
  employerEis: number;
  pcb: number;
  totalDeductions: number;
  netPay: number;
  hrdfLevy: number;
  employerContributions: number;
  employerCost: number;
  rulesetVersion: string;
  trace: Record<string, string>;
}

const TAX_BANDS: ReadonlyArray<{ width: number; rate: number }> = [
  { width: 5_000, rate: 0 },
  { width: 15_000, rate: 0.01 },
  { width: 15_000, rate: 0.03 },
  { width: 15_000, rate: 0.06 },
  { width: 20_000, rate: 0.11 },
  { width: 30_000, rate: 0.19 },
  { width: 300_000, rate: 0.25 },
  { width: 200_000, rate: 0.26 },
  { width: 1_400_000, rate: 0.28 },
  { width: Number.POSITIVE_INFINITY, rate: 0.3 },
];

export function roundMoney(value: number): number {
  return Math.round((value + Number.EPSILON) * 100) / 100;
}

function nextRinggit(value: number): number {
  return Math.ceil(value - Number.EPSILON);
}

function floorToFiveSen(value: number): number {
  return Math.floor((value + Number.EPSILON) * 20) / 20;
}

function nonNegative(value: number): number {
  const amount = roundMoney(value || 0);
  return amount > 0 ? amount : 0;
}

/** KWSP Third Schedule: Malaysian citizen under 60. */
export function calculateEpf(wageInput: number): { employee: number; employer: number } {
  const wage = nonNegative(wageInput);
  if (wage <= 10) return { employee: 0, employer: 0 };

  if (wage <= 5_000) {
    const upper = Math.ceil(wage / 20) * 20;
    return {
      employee: nextRinggit(upper * 0.11),
      employer: nextRinggit(upper * 0.13),
    };
  }
  if (wage <= 20_000) {
    const upper = Math.ceil(wage / 100) * 100;
    return {
      employee: nextRinggit(upper * 0.11),
      employer: nextRinggit(upper * 0.12),
    };
  }
  return { employee: nextRinggit(wage * 0.11), employer: nextRinggit(wage * 0.12) };
}

/** PERKESO first category, employee under 60, RM6,000 ceiling. */
export function calculateSocsoEis(wageInput: number): {
  employeeSocso: number;
  employerSocso: number;
  employeeEis: number;
  employerEis: number;
} {
  const wage = Math.min(6_000, nonNegative(wageInput));
  if (wage === 0) {
    return { employeeSocso: 0, employerSocso: 0, employeeEis: 0, employerEis: 0 };
  }
  if (wage <= 30) {
    return { employeeSocso: 0.1, employerSocso: 0.4, employeeEis: 0.05, employerEis: 0.05 };
  }
  const assumedWage = wage >= 6_000 ? 5_950 : Math.floor((wage - 0.01) / 100) * 100 + 50;
  return {
    employeeSocso: roundMoney(floorToFiveSen(assumedWage * 0.005)),
    employerSocso: roundMoney(floorToFiveSen(assumedWage * 0.0175)),
    employeeEis: roundMoney(assumedWage * 0.002),
    employerEis: roundMoney(assumedWage * 0.002),
  };
}

export function calculateAnnualTax(chargeableIncome: number): number {
  let remaining = Math.max(0, chargeableIncome);
  let tax = 0;
  for (const band of TAX_BANDS) {
    if (remaining <= 0) break;
    const taxable = Math.min(remaining, band.width);
    tax += taxable * band.rate;
    remaining -= taxable;
  }
  return roundMoney(tax);
}

/**
 * A transparent estimate, not an LHDN-certified MTD engine. The manual
 * override exists because a real payroll run must be able to use the figure
 * the employer's own tax computation produced.
 */
export function estimateMonthlyPcb(taxableMonthly: number, employeeEpfMonthly: number): number {
  const annualGross = Math.max(0, taxableMonthly) * 12;
  const individualRelief = 9_000;
  const epfRelief = Math.min(Math.max(0, employeeEpfMonthly) * 12, 4_000);
  const chargeable = Math.max(0, annualGross - individualRelief - epfRelief);
  return roundMoney(calculateAnnualTax(chargeable) / 12);
}

export function calculatePayroll(row: PayrollInput): PayrollCalculation {
  const basic = nonNegative(row.basic);
  const allowance = nonNegative(row.allowance);
  const bonus = nonNegative(row.bonus);
  const claim = nonNegative(row.claim);
  const zakat = nonNegative(row.zakat);
  const otherDeduction = nonNegative(row.otherDeduction);

  const hourlyRate = roundMoney(basic / 26 / 8);
  const overtimePay = roundMoney(
    hourlyRate *
      (Math.max(0, row.overtimeHours15 || 0) * 1.5 +
        Math.max(0, row.overtimeHours20 || 0) * 2 +
        Math.max(0, row.overtimeHours30 || 0) * 3),
  );

  const unpaidLeaveDays = Math.min(26, Math.max(0, row.unpaidLeaveDays || 0));
  const unpaidLeaveDeduction = roundMoney((basic / 26) * unpaidLeaveDays);

  const grossPay = roundMoney(
    basic + allowance + bonus + overtimePay + claim - unpaidLeaveDeduction,
  );
  const epfWage = roundMoney(Math.max(0, basic + allowance + bonus - unpaidLeaveDeduction));
  const socsoWage = roundMoney(
    Math.max(0, basic + allowance + bonus + overtimePay - unpaidLeaveDeduction),
  );
  const taxableWage = socsoWage;

  const epf = calculateEpf(epfWage);
  const social = calculateSocsoEis(socsoWage);

  const pcb =
    row.pcbMode === "manual"
      ? nonNegative(row.manualPcb)
      : estimateMonthlyPcb(taxableWage, epf.employee);

  const totalDeductions = roundMoney(
    epf.employee + social.employeeSocso + social.employeeEis + pcb + zakat + otherDeduction,
  );
  const netPay = roundMoney(grossPay - totalDeductions);
  const hrdfLevy = row.hrdfApplicable ? roundMoney(epfWage * 0.01) : 0;
  const employerContributions = roundMoney(
    epf.employer + social.employerSocso + social.employerEis + hrdfLevy,
  );

  return {
    ...row,
    basic,
    allowance,
    bonus,
    claim,
    zakat,
    otherDeduction,
    unpaidLeaveDays,
    hourlyRate,
    overtimePay,
    unpaidLeaveDeduction,
    grossPay,
    epfWage,
    socsoWage,
    taxableWage,
    employeeEpf: epf.employee,
    employerEpf: epf.employer,
    employeeSocso: social.employeeSocso,
    employerSocso: social.employerSocso,
    employeeEis: social.employeeEis,
    employerEis: social.employerEis,
    pcb,
    totalDeductions,
    netPay,
    hrdfLevy,
    employerContributions,
    employerCost: roundMoney(grossPay + employerContributions),
    rulesetVersion: RULESET_VERSION,
    trace: {
      hourlyRate: "basic / 26 days / 8 hours",
      overtimePay: "hourly rate x (1.5h + 2.0h + 3.0h weighted hours)",
      unpaidLeave: "(basic / 26) x unpaid days",
      epfWage: "basic + allowance + bonus - unpaid leave",
      socsoWage: "EPF wage + overtime, capped at RM6,000 for contribution",
      pcb:
        row.pcbMode === "manual"
          ? "manual override entered by HR"
          : "YA2025 estimate: (taxable x 12 - 9000 - min(EPF x 12, 4000)) through the bands / 12",
      netPay: "gross pay - employee deductions",
      employerCost: "gross pay + employer contributions",
    },
  };
}

/** The 16 values that go into one packed CKKS ciphertext. */
export function toSlotComponents(row: PayrollCalculation): Record<string, number> {
  return {
    basic: row.basic,
    allowance: row.allowance,
    bonus: row.bonus,
    overtimePay: row.overtimePay,
    claim: row.claim,
    unpaidLeaveDeduction: row.unpaidLeaveDeduction,
    employeeEpf: row.employeeEpf,
    employeeSocso: row.employeeSocso,
    employeeEis: row.employeeEis,
    pcb: row.pcb,
    zakat: row.zakat,
    otherDeduction: row.otherDeduction,
    employerEpf: row.employerEpf,
    employerSocso: row.employerSocso,
    employerEis: row.employerEis,
    hrdfLevy: row.hrdfLevy,
  };
}

export function batchTotals(rows: PayrollCalculation[]) {
  return rows.reduce(
    (totals, row) => ({
      grossPay: roundMoney(totals.grossPay + row.grossPay),
      employeeDeductions: roundMoney(totals.employeeDeductions + row.totalDeductions),
      netPay: roundMoney(totals.netPay + row.netPay),
      employerContributions: roundMoney(
        totals.employerContributions + row.employerContributions,
      ),
      employerCost: roundMoney(totals.employerCost + row.employerCost),
    }),
    {
      grossPay: 0,
      employeeDeductions: 0,
      netPay: 0,
      employerContributions: 0,
      employerCost: 0,
    },
  );
}

export function emptyInput(
  employee: { id: number; employee_no: string; name: string; hrdf_applicable?: boolean },
): PayrollInput {
  return {
    employeeId: employee.id,
    employeeNo: employee.employee_no,
    employeeName: employee.name,
    basic: 0,
    allowance: 0,
    bonus: 0,
    claim: 0,
    overtimeHours15: 0,
    overtimeHours20: 0,
    overtimeHours30: 0,
    unpaidLeaveDays: 0,
    pcbMode: "estimate",
    manualPcb: 0,
    zakat: 0,
    otherDeduction: 0,
    hrdfApplicable: employee.hrdf_applicable ?? true,
  };
}
