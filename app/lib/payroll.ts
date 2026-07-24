export type PayrollInput = {
  id: number;
  employee: string;
  staffNo: string;
  basic: number;
  allowance: number;
  bonus: number;
  claim: number;
  overtime15Hours: number;
  overtime20Hours: number;
  overtime30Hours: number;
  unpaidLeaveDays: number;
  pcbMode: "estimate" | "manual";
  manualPcb: number;
  zakat: number;
  otherDeduction: number;
  hrdfApplicable: boolean;
};

export type PayrollCalculation = PayrollInput & {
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
};

export const CALCULATION_BASIS = {
  epf: "KWSP Third Schedule effective 1 October 2025",
  socsoEis: "PERKESO RM6,000 wage ceiling effective 1 October 2024",
  pcb: "Transparent YA 2025 estimate; manual PCB override remains available",
  overtime: "Employment Act monthly ordinary-rate divisor of 26 and 8 hours/day",
} as const;

const TAX_BANDS = [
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
] as const;

export function roundMoney(value: number) {
  return Math.round((value + Number.EPSILON) * 100) / 100;
}

function nextRinggit(value: number) {
  return Math.ceil(value - Number.EPSILON);
}

function floorToFiveSen(value: number) {
  return Math.floor((value + Number.EPSILON) * 20) / 20;
}

/**
 * Malaysian citizen, under age 60. The Third Schedule uses wage ranges rather
 * than a raw percentage for wages up to RM20,000.
 */
export function calculateEpf(wageInput: number) {
  const wage = Math.max(0, roundMoney(wageInput));
  if (wage <= 10) return { employee: 0, employer: 0 };

  if (wage <= 5_000) {
    const scheduleUpperBound = Math.ceil(wage / 20) * 20;
    return {
      employee: nextRinggit(scheduleUpperBound * 0.11),
      employer: nextRinggit(scheduleUpperBound * 0.13),
    };
  }

  if (wage <= 20_000) {
    const scheduleUpperBound = Math.ceil(wage / 100) * 100;
    return {
      employee: nextRinggit(scheduleUpperBound * 0.11),
      employer: nextRinggit(scheduleUpperBound * 0.12),
    };
  }

  return {
    employee: nextRinggit(wage * 0.11),
    employer: nextRinggit(wage * 0.12),
  };
}

/**
 * First-category SOCSO and EIS estimate for a local employee below age 60.
 * PERKESO schedules use an assumed wage at the middle of each RM100 band.
 */
export function calculateSocsoEis(wageInput: number) {
  const wage = Math.max(0, Math.min(6_000, roundMoney(wageInput)));
  if (wage === 0) {
    return {
      employeeSocso: 0,
      employerSocso: 0,
      employeeEis: 0,
      employerEis: 0,
    };
  }
  if (wage <= 30) {
    return { employeeSocso: 0.1, employerSocso: 0.4, employeeEis: 0.05, employerEis: 0.05 };
  }

  const assumedWage =
    wage >= 6_000
      ? 5_950
      : Math.floor((wage - 0.01) / 100) * 100 + 50;

  return {
    employeeSocso: roundMoney(floorToFiveSen(assumedWage * 0.005)),
    employerSocso: roundMoney(floorToFiveSen(assumedWage * 0.0175)),
    employeeEis: roundMoney(assumedWage * 0.002),
    employerEis: roundMoney(assumedWage * 0.002),
  };
}

export function calculateAnnualTax(chargeableIncomeInput: number) {
  let remaining = Math.max(0, chargeableIncomeInput);
  let tax = 0;

  for (const band of TAX_BANDS) {
    if (remaining <= 0) break;
    const taxableInBand = Math.min(remaining, band.width);
    tax += taxableInBand * band.rate;
    remaining -= taxableInBand;
  }

  return roundMoney(tax);
}

export function estimateMonthlyPcb(
  taxableMonthlyIncome: number,
  employeeEpfMonthly: number,
) {
  const annualGross = Math.max(0, taxableMonthlyIncome) * 12;
  const individualRelief = 9_000;
  const epfRelief = Math.min(Math.max(0, employeeEpfMonthly) * 12, 4_000);
  const chargeableIncome = Math.max(0, annualGross - individualRelief - epfRelief);
  return roundMoney(calculateAnnualTax(chargeableIncome) / 12);
}

export function calculatePayroll(row: PayrollInput): PayrollCalculation {
  const basic = Math.max(0, roundMoney(row.basic));
  const allowance = Math.max(0, roundMoney(row.allowance));
  const bonus = Math.max(0, roundMoney(row.bonus));
  const claim = Math.max(0, roundMoney(row.claim));
  const hourlyRate = roundMoney(basic / 26 / 8);
  const overtimePay = roundMoney(
    hourlyRate *
      (Math.max(0, row.overtime15Hours) * 1.5 +
        Math.max(0, row.overtime20Hours) * 2 +
        Math.max(0, row.overtime30Hours) * 3),
  );
  const unpaidLeaveDays = Math.min(26, Math.max(0, row.unpaidLeaveDays));
  const unpaidLeaveDeduction = roundMoney((basic / 26) * unpaidLeaveDays);

  const grossPay = roundMoney(
    basic + allowance + bonus + overtimePay + claim - unpaidLeaveDeduction,
  );
  const epfWage = roundMoney(
    Math.max(0, basic + allowance + bonus - unpaidLeaveDeduction),
  );
  const socsoWage = roundMoney(
    Math.max(0, basic + allowance + bonus + overtimePay - unpaidLeaveDeduction),
  );
  const taxableWage = socsoWage;

  const epf = calculateEpf(epfWage);
  const social = calculateSocsoEis(socsoWage);
  const pcb =
    row.pcbMode === "manual"
      ? Math.max(0, roundMoney(row.manualPcb))
      : estimateMonthlyPcb(taxableWage, epf.employee);
  const totalDeductions = roundMoney(
    epf.employee +
      social.employeeSocso +
      social.employeeEis +
      pcb +
      Math.max(0, row.zakat) +
      Math.max(0, row.otherDeduction),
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
  };
}

export function calculateBatch(rows: PayrollInput[]) {
  return rows.map(calculatePayroll);
}

export function calculateBatchTotals(rows: PayrollCalculation[]) {
  return rows.reduce(
    (total, row) => ({
      grossPay: roundMoney(total.grossPay + row.grossPay),
      employeeDeductions: roundMoney(
        total.employeeDeductions + row.totalDeductions,
      ),
      netPay: roundMoney(total.netPay + row.netPay),
      employerContributions: roundMoney(
        total.employerContributions + row.employerContributions,
      ),
      employerCost: roundMoney(total.employerCost + row.employerCost),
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
