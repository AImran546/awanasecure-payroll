import type { CkksProof } from "./he";
import type { PayrollCalculation } from "./payroll";

type AuditRecord = {
  time: string;
  actor: string;
  action: string;
  object: string;
  result: string;
};

function safeFilePart(value: string) {
  return value
    .normalize("NFKD")
    .replace(/[^\w.-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .toLowerCase();
}

function downloadBlob(filename: string, blob: Blob) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
}

function csvCell(value: unknown) {
  const text = String(value ?? "");
  return `"${text.replaceAll('"', '""')}"`;
}

function toCsv(rows: unknown[][]) {
  return `\uFEFF${rows.map((row) => row.map(csvCell).join(",")).join("\r\n")}`;
}

export function downloadCsv(filename: string, rows: unknown[][]) {
  downloadBlob(
    filename,
    new Blob([toCsv(rows)], { type: "text/csv;charset=utf-8" }),
  );
}

function pdfSafe(value: string) {
  return value
    .normalize("NFKD")
    .replace(/[^\x20-\x7E]/g, "")
    .replaceAll("\\", "\\\\")
    .replaceAll("(", "\\(")
    .replaceAll(")", "\\)");
}

function makePdf(pages: string[][], title: string) {
  const objects: string[] = [];
  const pageIds = pages.map((_, index) => 4 + index * 2);
  objects[1] = "<< /Type /Catalog /Pages 2 0 R >>";
  objects[2] = `<< /Type /Pages /Kids [${pageIds
    .map((id) => `${id} 0 R`)
    .join(" ")}] /Count ${pages.length} >>`;
  objects[3] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";

  pages.forEach((lines, index) => {
    const pageId = 4 + index * 2;
    const contentId = pageId + 1;
    const content = [
      "BT",
      "/F1 10 Tf",
      "50 790 Td",
      "15 TL",
      ...lines.flatMap((line) => [`(${pdfSafe(line)}) Tj`, "T*"]),
      "ET",
    ].join("\n");
    objects[pageId] =
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] ` +
      `/Resources << /Font << /F1 3 0 R >> >> /Contents ${contentId} 0 R >>`;
    objects[contentId] =
      `<< /Length ${new TextEncoder().encode(content).length} >>\n` +
      `stream\n${content}\nendstream`;
  });

  const infoId = 4 + pages.length * 2;
  objects[infoId] =
    `<< /Title (${pdfSafe(title)}) /Producer (AwanaSecure Payroll) >>`;

  let pdf = "%PDF-1.4\n";
  const offsets = [0];
  for (let id = 1; id <= infoId; id += 1) {
    offsets[id] = new TextEncoder().encode(pdf).length;
    pdf += `${id} 0 obj\n${objects[id]}\nendobj\n`;
  }
  const xrefOffset = new TextEncoder().encode(pdf).length;
  pdf += `xref\n0 ${infoId + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let id = 1; id <= infoId; id += 1) {
    pdf += `${String(offsets[id]).padStart(10, "0")} 00000 n \n`;
  }
  pdf +=
    `trailer\n<< /Size ${infoId + 1} /Root 1 0 R /Info ${infoId} 0 R >>\n` +
    `startxref\n${xrefOffset}\n%%EOF`;

  return new Blob([new TextEncoder().encode(pdf)], {
    type: "application/pdf",
  });
}

function amount(value: number) {
  return `RM ${value.toFixed(2)}`;
}

function payslipLines(row: PayrollCalculation) {
  return [
    "AWANASECURE PAYROLL",
    "Mas Awana Services Sdn Bhd",
    "PAYSLIP - JULY 2026",
    "",
    `Employee: ${row.employee}`,
    `Staff ID: ${row.staffNo}`,
    "",
    "EARNINGS",
    `Basic salary                         ${amount(row.basic)}`,
    `Allowance                            ${amount(row.allowance)}`,
    `Bonus                                ${amount(row.bonus)}`,
    `Overtime                             ${amount(row.overtimePay)}`,
    `Claims                               ${amount(row.claim)}`,
    `Unpaid leave                       - ${amount(row.unpaidLeaveDeduction)}`,
    `Gross pay                            ${amount(row.grossPay)}`,
    "",
    "EMPLOYEE DEDUCTIONS",
    `EPF                                  ${amount(row.employeeEpf)}`,
    `SOCSO                                ${amount(row.employeeSocso)}`,
    `EIS                                  ${amount(row.employeeEis)}`,
    `PCB (${row.pcbMode})                       ${amount(row.pcb)}`,
    `Zakat                                ${amount(row.zakat)}`,
    `Other                                ${amount(row.otherDeduction)}`,
    `Total deductions                     ${amount(row.totalDeductions)}`,
    "",
    `NET PAY                              ${amount(row.netPay)}`,
    "",
    "Generated inside the Bank Portal demonstration boundary.",
  ];
}

export function downloadPayslip(row: PayrollCalculation) {
  const filename = `payslip-july-2026-${safeFilePart(row.staffNo)}.pdf`;
  downloadBlob(filename, makePdf([payslipLines(row)], `${row.employee} payslip`));
}

export function downloadPayslipPack(rows: PayrollCalculation[]) {
  downloadBlob(
    "payslip-pack-july-2026.pdf",
    makePdf(rows.map(payslipLines), "July 2026 employee payslip pack"),
  );
}

export function downloadBatchSummary({
  batchId,
  status,
  rows,
  proof,
}: {
  batchId: string;
  status: string;
  rows: PayrollCalculation[];
  proof: CkksProof | null;
}) {
  const totalNet = rows.reduce((sum, row) => sum + row.netPay, 0);
  const lines = [
    "AWANASECURE PAYROLL - BATCH STATUS SUMMARY",
    "",
    `Batch ID: ${batchId}`,
    "Period: July 2026",
    `Status: ${status}`,
    `Employees: ${rows.length}`,
    `Signed control total: ${amount(totalNet)}`,
    `CKKS proof: ${proof?.verified ? "Verified" : "Not generated"}`,
    `Ciphertext hash: ${proof?.outputHash ?? "Not available"}`,
    `Generated: ${new Date().toLocaleString("en-MY")}`,
  ];
  downloadBlob(
    `${safeFilePart(batchId)}-status-summary.pdf`,
    makePdf([lines], `${batchId} status summary`),
  );
}

export function downloadStatutoryCsv(rows: PayrollCalculation[]) {
  downloadCsv("statutory-submission-july-2026.csv", [
    [
      "Staff ID",
      "Employee",
      "EPF wage",
      "EPF employee",
      "EPF employer",
      "SOCSO wage",
      "SOCSO employee",
      "SOCSO employer",
      "EIS employee",
      "EIS employer",
      "PCB",
      "HRDF levy",
    ],
    ...rows.map((row) => [
      row.staffNo,
      row.employee,
      row.epfWage.toFixed(2),
      row.employeeEpf.toFixed(2),
      row.employerEpf.toFixed(2),
      row.socsoWage.toFixed(2),
      row.employeeSocso.toFixed(2),
      row.employerSocso.toFixed(2),
      row.employeeEis.toFixed(2),
      row.employerEis.toFixed(2),
      row.pcb.toFixed(2),
      row.hrdfLevy.toFixed(2),
    ]),
  ]);
}

export function downloadAuditCsv(entries: AuditRecord[]) {
  downloadCsv("approval-audit-extract-july-2026.csv", [
    ["Timestamp", "Actor", "Action", "Object", "Result"],
    ...entries.map((entry) => [
      entry.time,
      entry.actor,
      entry.action,
      entry.object,
      entry.result,
    ]),
  ]);
}

export function downloadPayrollRegister(rows: PayrollCalculation[]) {
  downloadCsv("payroll-register-july-2026.csv", [
    [
      "Staff ID",
      "Employee",
      "Gross pay",
      "Deductions",
      "Net pay",
      "Employer contributions",
      "Employer cost",
    ],
    ...rows.map((row) => [
      row.staffNo,
      row.employee,
      row.grossPay.toFixed(2),
      row.totalDeductions.toFixed(2),
      row.netPay.toFixed(2),
      row.employerContributions.toFixed(2),
      row.employerCost.toFixed(2),
    ]),
  ]);
}
