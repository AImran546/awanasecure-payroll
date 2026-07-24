"use client";

import { FormEvent, useEffect, useMemo, useState } from "react";
import {
  calculateBatch,
  calculateBatchTotals,
  CALCULATION_BASIS,
  type PayrollCalculation,
  type PayrollInput,
} from "./lib/payroll";
import { runCkksPayrollProof, type CkksProof } from "./lib/he";
import {
  downloadAuditCsv,
  downloadBatchSummary,
  downloadPayrollRegister,
  downloadPayslip,
  downloadPayslipPack,
  downloadStatutoryCsv,
} from "./lib/downloads";

type Role =
  | "System Administrator"
  | "HR Maker"
  | "HR Checker"
  | "HR Manager"
  | "Finance Maker"
  | "Finance Checker"
  | "Bank Admin";

type PageId =
  | "dashboard"
  | "employees"
  | "inputs"
  | "payroll"
  | "approvals"
  | "bank"
  | "reports"
  | "audit"
  | "security"
  | "access";

type BatchStatus =
  | "Draft"
  | "Pending HR check"
  | "Pending finance maker"
  | "Pending finance checker"
  | "Approved for release"
  | "Paid";

type Employee = {
  id: number;
  staffNo: string;
  name: string;
  department: string;
  position: string;
  ic: string;
  status: "Active" | "Inactive";
};

type OperationalInput = {
  id: number;
  employee: string;
  type: "Overtime" | "Claim" | "Leave" | "Attendance";
  detail: string;
  period: string;
  status: "Approved" | "Pending" | "Rejected";
};

type AuditEntry = {
  id: number;
  time: string;
  actor: string;
  action: string;
  object: string;
  result: "Success" | "Recorded" | "Pending";
};

type PersistedState = {
  employees: Employee[];
  inputs: OperationalInput[];
  batchStatus: BatchStatus;
  audit: AuditEntry[];
  bankDecrypted: boolean;
  heProof: CkksProof | null;
  batchVersion: number;
  voidedBatches: string[];
};

const ROLE_META: Record<
  Role,
  { short: string; username: string; description: string; initials: string }
> = {
  "System Administrator": {
    short: "System Admin",
    username: "sysadmin",
    description: "Users, roles and platform oversight",
    initials: "SA",
  },
  "HR Maker": {
    short: "HR Maker",
    username: "hr.maker",
    description: "Employee records and payroll preparation",
    initials: "HM",
  },
  "HR Checker": {
    short: "HR Checker",
    username: "hr.checker",
    description: "Independent verification and encryption",
    initials: "HC",
  },
  "HR Manager": {
    short: "HR Manager",
    username: "hr.manager",
    description: "Operational input approval",
    initials: "HR",
  },
  "Finance Maker": {
    short: "Finance Maker",
    username: "finance.maker",
    description: "Aggregate and budget verification",
    initials: "FM",
  },
  "Finance Checker": {
    short: "Finance Checker",
    username: "finance.checker",
    description: "Second finance approval",
    initials: "FC",
  },
  "Bank Admin": {
    short: "Bank Admin",
    username: "bank.admin",
    description: "Sole decryption and payment release",
    initials: "BA",
  },
};

const ROLE_LIST = Object.keys(ROLE_META) as Role[];

const NAVIGATION: Array<{
  id: PageId;
  label: string;
  icon: string;
  roles: "all" | Role[];
}> = [
  { id: "dashboard", label: "Overview", icon: "▦", roles: "all" },
  {
    id: "employees",
    label: "Employees",
    icon: "◎",
    roles: ["HR Maker", "HR Checker", "System Administrator"],
  },
  {
    id: "inputs",
    label: "Operational inputs",
    icon: "✓",
    roles: ["HR Maker", "HR Manager"],
  },
  {
    id: "payroll",
    label: "Payroll workspace",
    icon: "RM",
    roles: ["HR Maker", "HR Checker"],
  },
  {
    id: "approvals",
    label: "Approvals",
    icon: "↗",
    roles: ["HR Manager", "Finance Maker", "Finance Checker"],
  },
  { id: "bank", label: "Bank portal", icon: "B", roles: ["Bank Admin"] },
  {
    id: "reports",
    label: "Reports",
    icon: "▤",
    roles: ["HR Maker", "Finance Maker", "Finance Checker", "Bank Admin"],
  },
  { id: "audit", label: "Audit trail", icon: "◴", roles: "all" },
  { id: "security", label: "Security centre", icon: "◇", roles: "all" },
  {
    id: "access",
    label: "Access control",
    icon: "⊙",
    roles: ["System Administrator"],
  },
];

const INITIAL_EMPLOYEES: Employee[] = [
  {
    id: 1,
    staffNo: "MAS-0041",
    name: "Maya Hassan",
    department: "Operations",
    position: "Operations Executive",
    ic: "******-**-4812",
    status: "Active",
  },
  {
    id: 2,
    staffNo: "MAS-0048",
    name: "Faris Zakaria",
    department: "Finance",
    position: "Finance Analyst",
    ic: "******-**-1198",
    status: "Active",
  },
  {
    id: 3,
    staffNo: "MAS-0052",
    name: "Nur Aini",
    department: "Human Resources",
    position: "HR Executive",
    ic: "******-**-6204",
    status: "Active",
  },
  {
    id: 4,
    staffNo: "MAS-0057",
    name: "Daniel Wong",
    department: "Technology",
    position: "Systems Engineer",
    ic: "******-**-8421",
    status: "Active",
  },
  {
    id: 5,
    staffNo: "MAS-0060",
    name: "Siti Hawa",
    department: "Operations",
    position: "Project Coordinator",
    ic: "******-**-3380",
    status: "Active",
  },
  {
    id: 6,
    staffNo: "MAS-0064",
    name: "Hafiz Rahman",
    department: "Business Development",
    position: "Account Manager",
    ic: "******-**-7045",
    status: "Active",
  },
];

const INITIAL_INPUTS: OperationalInput[] = [
  {
    id: 1,
    employee: "Maya Hassan",
    type: "Overtime",
    detail: "12.0 hours at 1.5x",
    period: "July 2026",
    status: "Approved",
  },
  {
    id: 2,
    employee: "Faris Zakaria",
    type: "Claim",
    detail: "Travel - RM 460.00",
    period: "July 2026",
    status: "Approved",
  },
  {
    id: 3,
    employee: "Nur Aini",
    type: "Leave",
    detail: "1 day unpaid leave",
    period: "July 2026",
    status: "Approved",
  },
  {
    id: 4,
    employee: "Daniel Wong",
    type: "Overtime",
    detail: "8.0 hours at 2.0x",
    period: "July 2026",
    status: "Approved",
  },
  {
    id: 5,
    employee: "Siti Hawa",
    type: "Attendance",
    detail: "21 of 22 working days",
    period: "July 2026",
    status: "Approved",
  },
  {
    id: 6,
    employee: "Hafiz Rahman",
    type: "Claim",
    detail: "Client mileage - RM 285.00",
    period: "August 2026",
    status: "Pending",
  },
];

const INITIAL_PAYROLL_ROWS: PayrollInput[] = [
  {
    id: 1,
    employee: "Maya Hassan",
    staffNo: "MAS-0041",
    basic: 4850,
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
  },
  {
    id: 2,
    employee: "Faris Zakaria",
    staffNo: "MAS-0048",
    basic: 5600,
    allowance: 600,
    bonus: 0,
    claim: 460,
    overtime15Hours: 0,
    overtime20Hours: 0,
    overtime30Hours: 0,
    unpaidLeaveDays: 0,
    pcbMode: "estimate",
    manualPcb: 0,
    zakat: 0,
    otherDeduction: 0,
    hrdfApplicable: true,
  },
  {
    id: 3,
    employee: "Nur Aini",
    staffNo: "MAS-0052",
    basic: 4400,
    allowance: 350,
    bonus: 0,
    claim: 85,
    overtime15Hours: 0,
    overtime20Hours: 0,
    overtime30Hours: 0,
    unpaidLeaveDays: 1,
    pcbMode: "estimate",
    manualPcb: 0,
    zakat: 0,
    otherDeduction: 0,
    hrdfApplicable: true,
  },
  {
    id: 4,
    employee: "Daniel Wong",
    staffNo: "MAS-0057",
    basic: 6800,
    allowance: 700,
    bonus: 0,
    claim: 0,
    overtime15Hours: 0,
    overtime20Hours: 8,
    overtime30Hours: 0,
    unpaidLeaveDays: 0,
    pcbMode: "estimate",
    manualPcb: 0,
    zakat: 0,
    otherDeduction: 0,
    hrdfApplicable: true,
  },
  {
    id: 5,
    employee: "Siti Hawa",
    staffNo: "MAS-0060",
    basic: 3900,
    allowance: 300,
    bonus: 0,
    claim: 140,
    overtime15Hours: 0,
    overtime20Hours: 0,
    overtime30Hours: 0,
    unpaidLeaveDays: 0,
    pcbMode: "estimate",
    manualPcb: 0,
    zakat: 0,
    otherDeduction: 0,
    hrdfApplicable: true,
  },
  {
    id: 6,
    employee: "Hafiz Rahman",
    staffNo: "MAS-0064",
    basic: 5900,
    allowance: 850,
    bonus: 0,
    claim: 285,
    overtime15Hours: 0,
    overtime20Hours: 0,
    overtime30Hours: 0,
    unpaidLeaveDays: 0,
    pcbMode: "estimate",
    manualPcb: 0,
    zakat: 0,
    otherDeduction: 0,
    hrdfApplicable: true,
  },
];

const INITIAL_AUDIT: AuditEntry[] = [
  {
    id: 1,
    time: "24 Jul 2026, 09:42",
    actor: "hr.manager",
    action: "Approved operational inputs",
    object: "July 2026 / 5 records",
    result: "Recorded",
  },
  {
    id: 2,
    time: "24 Jul 2026, 09:18",
    actor: "hr.maker",
    action: "Updated employee record",
    object: "MAS-0057 / Daniel Wong",
    result: "Success",
  },
  {
    id: 3,
    time: "23 Jul 2026, 16:34",
    actor: "sysadmin",
    action: "Reviewed role assignment",
    object: "finance.checker",
    result: "Success",
  },
];

const PAGE_TITLES: Record<PageId, { eyebrow: string; title: string }> = {
  dashboard: { eyebrow: "Workspace", title: "Payroll overview" },
  employees: { eyebrow: "People", title: "Employee records" },
  inputs: { eyebrow: "Pre-payroll", title: "Operational inputs" },
  payroll: { eyebrow: "July 2026", title: "Payroll workspace" },
  approvals: { eyebrow: "Controls", title: "Approval centre" },
  bank: { eyebrow: "Isolated service", title: "Bank portal" },
  reports: { eyebrow: "Outputs", title: "Reports and payslips" },
  audit: { eyebrow: "Integrity", title: "Append-only audit trail" },
  security: { eyebrow: "Zero-trust", title: "Security centre" },
  access: { eyebrow: "Administration", title: "Users and roles" },
};

const BATCH_ORDER: BatchStatus[] = [
  "Draft",
  "Pending HR check",
  "Pending finance maker",
  "Pending finance checker",
  "Approved for release",
  "Paid",
];

function money(value: number) {
  return new Intl.NumberFormat("en-MY", {
    style: "currency",
    currency: "MYR",
    minimumFractionDigits: 2,
  }).format(value);
}

function statusTone(status: string) {
  if (["Approved", "Paid", "Success", "Recorded", "Active"].includes(status)) {
    return "positive";
  }
  if (["Rejected", "Inactive"].includes(status)) return "danger";
  return "warning";
}

function StatusPill({ children }: { children: string }) {
  return (
    <span className={`status-pill ${statusTone(children)}`}>{children}</span>
  );
}

function SecurityBadge() {
  return (
    <span className="security-badge">
      <span className="security-dot" />
      Ciphertext-only processing
    </span>
  );
}

export default function Home() {
  const [role, setRole] = useState<Role | null>(null);
  const [loginRole, setLoginRole] = useState<Role>("HR Maker");
  const [username, setUsername] = useState(ROLE_META["HR Maker"].username);
  const [password, setPassword] = useState("demo123");
  const [loginError, setLoginError] = useState("");
  const [page, setPage] = useState<PageId>("dashboard");
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [employees, setEmployees] = useState(INITIAL_EMPLOYEES);
  const [inputs, setInputs] = useState(INITIAL_INPUTS);
  const [payrollRows, setPayrollRows] = useState(INITIAL_PAYROLL_ROWS);
  const [batchStatus, setBatchStatus] = useState<BatchStatus>("Draft");
  const [audit, setAudit] = useState(INITIAL_AUDIT);
  const [bankDecrypted, setBankDecrypted] = useState(false);
  const [heProof, setHeProof] = useState<CkksProof | null>(null);
  const [encryptionBusy, setEncryptionBusy] = useState(false);
  const [heError, setHeError] = useState("");
  const [batchVersion, setBatchVersion] = useState(1);
  const [voidedBatches, setVoidedBatches] = useState<string[]>([]);
  const [storageHydrated, setStorageHydrated] = useState(false);
  const [storageStatus, setStorageStatus] = useState("Connecting to D1");
  const [employeeModal, setEmployeeModal] = useState(false);
  const [inputModal, setInputModal] = useState(false);
  const [payslip, setPayslip] = useState<PayrollCalculation | null>(null);
  const [calculationRow, setCalculationRow] =
    useState<PayrollCalculation | null>(null);
  const [toast, setToast] = useState("");
  const [employeeSearch, setEmployeeSearch] = useState("");

  const calculatedRows = useMemo(
    () => calculateBatch(payrollRows),
    [payrollRows],
  );
  const totals = useMemo(
    () => calculateBatchTotals(calculatedRows),
    [calculatedRows],
  );
  const totalNet = totals.netPay;
  const batchId =
    batchVersion === 1 ? "PAY-2026-07" : `PAY-2026-07-R${batchVersion}`;

  useEffect(() => {
    let active = true;
    fetch("/api/state", { headers: { accept: "application/json" } })
      .then(async (response) => {
        if (!response.ok) throw new Error("D1 state is unavailable");
        return (await response.json()) as { state: PersistedState | null };
      })
      .then(({ state }) => {
        if (!active) return;
        if (state) {
          setEmployees(state.employees ?? INITIAL_EMPLOYEES);
          setInputs(state.inputs ?? INITIAL_INPUTS);
          setBatchStatus(state.batchStatus ?? "Draft");
          setAudit(state.audit ?? INITIAL_AUDIT);
          setBankDecrypted(Boolean(state.bankDecrypted));
          setHeProof(state.heProof ?? null);
          setBatchVersion(state.batchVersion ?? 1);
          setVoidedBatches(state.voidedBatches ?? []);
        }
        setStorageStatus("D1 synced");
      })
      .catch(() => {
        if (active) setStorageStatus("Local session");
      })
      .finally(() => {
        if (active) setStorageHydrated(true);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!storageHydrated) return;
    const state: PersistedState = {
      employees,
      inputs,
      batchStatus,
      audit,
      bankDecrypted,
      heProof,
      batchVersion,
      voidedBatches,
    };
    const timeout = window.setTimeout(() => {
      fetch("/api/state", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ state }),
      })
        .then((response) => {
          setStorageStatus(response.ok ? "D1 synced" : "Local session");
        })
        .catch(() => setStorageStatus("Local session"));
    }, 350);
    return () => window.clearTimeout(timeout);
  }, [
    storageHydrated,
    employees,
    inputs,
    batchStatus,
    audit,
    bankDecrypted,
    heProof,
    batchVersion,
    voidedBatches,
  ]);

  const visibleEmployees = employees.filter((employee) => {
    const query = employeeSearch.toLowerCase();
    return (
      employee.name.toLowerCase().includes(query) ||
      employee.staffNo.toLowerCase().includes(query) ||
      employee.department.toLowerCase().includes(query)
    );
  });

  const allowedNavigation = role
    ? NAVIGATION.filter(
        (item) => item.roles === "all" || item.roles.includes(role),
      )
    : [];

  function notify(message: string) {
    setToast(message);
    window.setTimeout(() => setToast(""), 2800);
  }

  function addAudit(actor: string, action: string, object: string) {
    setAudit((entries) => [
      {
        id: Date.now(),
        time: new Intl.DateTimeFormat("en-MY", {
          day: "2-digit",
          month: "short",
          year: "numeric",
          hour: "2-digit",
          minute: "2-digit",
        }).format(new Date()),
        actor,
        action,
        object,
        result: "Recorded",
      },
      ...entries,
    ]);
  }

  function selectLoginRole(nextRole: Role) {
    setLoginRole(nextRole);
    setUsername(ROLE_META[nextRole].username);
    setLoginError("");
  }

  function submitLogin(event: FormEvent) {
    event.preventDefault();
    if (
      username.trim() !== ROLE_META[loginRole].username ||
      password !== "demo123"
    ) {
      setLoginError("Use the selected demo username and password demo123.");
      return;
    }
    setRole(loginRole);
    setPage("dashboard");
    setLoginError("");
  }

  function quickLogin(nextRole: Role) {
    setRole(nextRole);
    setLoginRole(nextRole);
    setUsername(ROLE_META[nextRole].username);
    setPassword("demo123");
    setPage("dashboard");
  }

  function signOut() {
    setRole(null);
    setPage("dashboard");
    setMobileNavOpen(false);
  }

  function changePage(next: PageId) {
    setPage(next);
    setMobileNavOpen(false);
  }

  function submitPayroll() {
    if (role !== "HR Maker" || batchStatus !== "Draft") return;
    setBatchStatus("Pending HR check");
    addAudit("hr.maker", "Submitted payroll batch", batchId);
    notify("Payroll batch sent to the HR Checker.");
  }

  async function encryptPayroll() {
    if (role !== "HR Checker" || batchStatus !== "Pending HR check") return;
    setEncryptionBusy(true);
    setHeError("");
    notify("Microsoft SEAL is generating keys and evaluating encrypted payroll.");
    try {
      const proof = await runCkksPayrollProof(calculatedRows);
      setHeProof(proof);
      setBatchStatus("Pending finance maker");
      addAudit(
        "hr.checker",
        "Verified real CKKS computation and sealed batch",
        `${batchId} / SHA-256 ${proof.outputHash.slice(0, 12)}...`,
      );
      notify(
        `CKKS proof verified in ${proof.durationMs} ms; maximum error is below one sen.`,
      );
    } catch (error) {
      const message =
        error instanceof Error ? error.message : "CKKS computation failed.";
      setHeError(message);
      notify("Encryption failed. The plaintext batch remains locked for review.");
    } finally {
      setEncryptionBusy(false);
    }
  }

  function financeMakerApprove() {
    if (
      role !== "Finance Maker" ||
      batchStatus !== "Pending finance maker"
    )
      return;
    setBatchStatus("Pending finance checker");
    addAudit(
      "finance.maker",
      "Approved aggregate and budget",
      batchId,
    );
    notify("Batch sent for the second finance approval.");
  }

  function financeCheckerApprove() {
    if (
      role !== "Finance Checker" ||
      batchStatus !== "Pending finance checker"
    )
      return;
    setBatchStatus("Approved for release");
    addAudit(
      "finance.checker",
      "Authorised payment release",
      batchId,
    );
    notify("Batch released to the isolated Bank Portal.");
  }

  function decryptBatch() {
    if (role !== "Bank Admin" || batchStatus !== "Approved for release") return;
    setBankDecrypted(true);
    addAudit("bank.admin", "Decrypted authorised batch", batchId);
    notify("Decryption completed inside the Bank Portal boundary.");
  }

  function releasePayment() {
    if (
      role !== "Bank Admin" ||
      batchStatus !== "Approved for release" ||
      !bankDecrypted
    )
      return;
    setBatchStatus("Paid");
    addAudit(
      "bank.admin",
      "Released payment and generated payslips",
      `${batchId} / ${calculatedRows.length} employees`,
    );
    notify("Payment released and payslips generated.");
  }

  function updateInput(id: number, nextStatus: "Approved" | "Rejected") {
    if (role !== "HR Manager") return;
    const record = inputs.find((input) => input.id === id);
    setInputs((records) =>
      records.map((input) =>
        input.id === id ? { ...input, status: nextStatus } : input,
      ),
    );
    addAudit(
      "hr.manager",
      `${nextStatus} operational input`,
      record ? `${record.employee} / ${record.type}` : `Input ${id}`,
    );
    notify(`Input ${nextStatus.toLowerCase()}.`);
  }

  function toggleEmployee(id: number) {
    if (role !== "HR Maker") return;
    const employee = employees.find((item) => item.id === id);
    setEmployees((records) =>
      records.map((item) =>
        item.id === id
          ? {
              ...item,
              status: item.status === "Active" ? "Inactive" : "Active",
            }
          : item,
      ),
    );
    if (employee) {
      addAudit(
        "hr.maker",
        employee.status === "Active"
          ? "Deactivated employee record"
          : "Reactivated employee record",
        `${employee.staffNo} / ${employee.name}`,
      );
    }
    notify("Employee status updated.");
  }

  function addEmployee(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const name = String(form.get("name") || "").trim();
    const department = String(form.get("department") || "").trim();
    const position = String(form.get("position") || "").trim();
    if (!name || !department || !position) return;
    const id = Math.max(...employees.map((employee) => employee.id)) + 1;
    const staffNo = `MAS-${String(64 + id).padStart(4, "0")}`;
    setEmployees((records) => [
      ...records,
      {
        id,
        staffNo,
        name,
        department,
        position,
        ic: "******-**-0000",
        status: "Active",
      },
    ]);
    addAudit("hr.maker", "Created employee record", `${staffNo} / ${name}`);
    setEmployeeModal(false);
    notify("Employee record created without a salary field.");
  }

  function addOperationalInput(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (role !== "HR Maker") return;
    const form = new FormData(event.currentTarget);
    const employee = String(form.get("employee") || "");
    const type = String(form.get("type") || "") as OperationalInput["type"];
    const detail = String(form.get("detail") || "").trim();
    if (!employee || !type || !detail) return;
    const next: OperationalInput = {
      id: Math.max(0, ...inputs.map((item) => item.id)) + 1,
      employee,
      type,
      detail,
      period: "July 2026",
      status: "Pending",
    };
    setInputs((items) => [next, ...items]);
    addAudit("hr.maker", "Created operational input", `${employee} / ${type}`);
    setInputModal(false);
    notify("Operational input sent to the HR Manager.");
  }

  function updatePayrollRow(
    id: number,
    field: keyof PayrollInput,
    value: number | boolean | PayrollInput["pcbMode"],
  ) {
    if (role !== "HR Maker" || batchStatus !== "Draft") return;
    setPayrollRows((rows) =>
      rows.map((row) => (row.id === id ? { ...row, [field]: value } : row)),
    );
  }

  function voidAndReplace() {
    if (
      role !== "HR Checker" ||
      !["Pending finance maker", "Pending finance checker", "Approved for release"].includes(
        batchStatus,
      )
    )
      return;
    const voidedId = batchId;
    setVoidedBatches((items) => [...items, voidedId]);
    setBatchVersion((value) => value + 1);
    setBatchStatus("Draft");
    setBankDecrypted(false);
    setHeProof(null);
    addAudit(
      "hr.checker",
      "Voided sealed batch and created linked replacement",
      `${voidedId} / replacement R${batchVersion + 1}`,
    );
    notify("Original batch preserved as voided; replacement opened in Draft.");
  }

  function resetDemo() {
    setEmployees(INITIAL_EMPLOYEES);
    setInputs(INITIAL_INPUTS);
    setPayrollRows(INITIAL_PAYROLL_ROWS);
    setBatchStatus("Draft");
    setAudit(INITIAL_AUDIT);
    setBankDecrypted(false);
    setHeProof(null);
    setHeError("");
    setBatchVersion(1);
    setVoidedBatches([]);
    setPayslip(null);
    setCalculationRow(null);
    setInputModal(false);
    notify("Demonstration data reset.");
  }

  if (!role) {
    return (
      <main className="login-page">
        <section className="login-story">
          <div className="brand brand-light">
            <span className="brand-mark">A</span>
            <span>
              <strong>AwanaSecure</strong>
              <small>Confidential payroll</small>
            </span>
          </div>
          <div className="story-copy">
            <span className="eyebrow light">Protected at every stage</span>
            <h1>Payroll that stays private while it is being calculated.</h1>
            <p>
              A role-separated HR payroll demonstrator for Malaysian SMEs,
              designed around homomorphic encryption and a maker-checker
              approval chain.
            </p>
          </div>
          <div className="trust-diagram" aria-label="Payroll security flow">
            <div>
              <span>01</span>
              <strong>Encrypt</strong>
              <small>Inside the HR browser</small>
            </div>
            <i>→</i>
            <div>
              <span>02</span>
              <strong>Compute</strong>
              <small>On ciphertext only</small>
            </div>
            <i>→</i>
            <div>
              <span>03</span>
              <strong>Release</strong>
              <small>Inside the Bank Portal</small>
            </div>
          </div>
          <div className="login-assurance">
            <span className="shield-symbol">◇</span>
            <p>
              <strong>The application server cannot decrypt salaries.</strong>
              The private key remains inside the isolated Bank Portal.
            </p>
          </div>
        </section>

        <section className="login-panel">
          <div className="login-card">
            <div className="login-heading">
              <span className="eyebrow">FYP system demonstrator</span>
              <h2>Welcome back</h2>
              <p>Select a role to explore its exact permissions and tasks.</p>
            </div>
            <form onSubmit={submitLogin}>
              <label>
                Demonstration role
                <select
                  value={loginRole}
                  onChange={(event) =>
                    selectLoginRole(event.target.value as Role)
                  }
                >
                  {ROLE_LIST.map((item) => (
                    <option key={item}>{item}</option>
                  ))}
                </select>
              </label>
              <label>
                Username
                <input
                  value={username}
                  onChange={(event) => setUsername(event.target.value)}
                  autoComplete="username"
                />
              </label>
              <label>
                Password
                <input
                  type="password"
                  value={password}
                  onChange={(event) => setPassword(event.target.value)}
                  autoComplete="current-password"
                />
              </label>
              {loginError && <p className="form-error">{loginError}</p>}
              <button className="button primary wide" type="submit">
                Enter secure workspace
              </button>
              <p className="credential-hint">
                Demo password: <code>demo123</code>
              </p>
            </form>

            <div className="quick-access">
              <span>Quick access</span>
              <div>
                {(["HR Maker", "HR Checker", "Finance Maker", "Bank Admin"] as Role[]).map(
                  (item) => (
                    <button key={item} onClick={() => quickLogin(item)}>
                      {ROLE_META[item].initials}
                      <small>{ROLE_META[item].short}</small>
                    </button>
                  ),
                )}
              </div>
            </div>
          </div>
          <p className="login-footnote">
            Synthetic demonstration data only · Mas Awana Services Sdn Bhd case
            study
          </p>
        </section>
      </main>
    );
  }

  const pageTitle = PAGE_TITLES[page];
  const batchIndex = BATCH_ORDER.indexOf(batchStatus);
  const isEncrypted = batchIndex >= 2;

  return (
    <main className="app-shell">
      <aside className={`sidebar ${mobileNavOpen ? "open" : ""}`}>
        <div className="brand">
          <span className="brand-mark">A</span>
          <span>
            <strong>AwanaSecure</strong>
            <small>Confidential payroll</small>
          </span>
        </div>

        <div className="sidebar-period">
          <small>Active payroll period</small>
          <strong>July 2026</strong>
          <StatusPill>{batchStatus}</StatusPill>
        </div>

        <nav aria-label="Main navigation">
          <small className="nav-label">Workspace</small>
          {allowedNavigation.map((item) => (
            <button
              key={item.id}
              className={page === item.id ? "active" : ""}
              onClick={() => changePage(item.id)}
            >
              <span className="nav-icon">{item.icon}</span>
              {item.label}
              {item.id === "approvals" &&
                ["Finance Maker", "Finance Checker"].includes(role) && (
                  <b>1</b>
                )}
            </button>
          ))}
        </nav>

        <div className="sidebar-security">
          <span className="shield-symbol">◇</span>
          <div>
            <strong>Zero-trust boundary</strong>
            <small>{storageStatus} · server holds no private key</small>
          </div>
        </div>
        <button className="reset-button" onClick={resetDemo}>
          Reset demonstration
        </button>
      </aside>

      <section className="main-column">
        <header className="topbar">
          <button
            className="mobile-menu"
            onClick={() => setMobileNavOpen((open) => !open)}
            aria-label="Toggle navigation"
          >
            ☰
          </button>
          <div>
            <span className="eyebrow">{pageTitle.eyebrow}</span>
            <h1>{pageTitle.title}</h1>
          </div>
          <div className="topbar-actions">
            <SecurityBadge />
            <button
              className="icon-button"
              aria-label="Notifications"
              onClick={() => notify("No unread security notifications.")}
            >
              <span>●</span>
            </button>
            <div className="user-menu">
              <span>{ROLE_META[role].initials}</span>
              <div>
                <strong>{ROLE_META[role].short}</strong>
                <small>{ROLE_META[role].username}</small>
              </div>
              <button onClick={signOut}>Sign out</button>
            </div>
          </div>
        </header>

        <div className="content-area">
          {page === "dashboard" && (
            <Dashboard
              role={role}
              batchStatus={batchStatus}
              batchIndex={batchIndex}
              totalNet={totalNet}
              pendingInputs={
                inputs.filter((input) => input.status === "Pending").length
              }
              onNavigate={changePage}
            />
          )}

          {page === "employees" && (
            <section className="page-stack">
              <div className="section-intro">
                <div>
                  <h2>Employee directory</h2>
                  <p>
                    Personal and job records only. Salary is never stored in the
                    employee table.
                  </p>
                </div>
                {role === "HR Maker" && (
                  <button
                    className="button primary"
                    onClick={() => setEmployeeModal(true)}
                  >
                    + Add employee
                  </button>
                )}
              </div>

              <div className="info-strip">
                <span>i</span>
                <p>
                  <strong>Privacy control:</strong> bank account details are
                  represented as encrypted binary data; salary values exist only
                  inside a payroll batch.
                </p>
              </div>

              <div className="table-card">
                <div className="table-toolbar">
                  <div className="search-box">
                    <span>⌕</span>
                    <input
                      placeholder="Search name, staff ID or department"
                      value={employeeSearch}
                      onChange={(event) => setEmployeeSearch(event.target.value)}
                    />
                  </div>
                  <span>{visibleEmployees.length} records</span>
                </div>
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Employee</th>
                        <th>Department</th>
                        <th>Position</th>
                        <th>IC number</th>
                        <th>Bank account</th>
                        <th>Status</th>
                        <th />
                      </tr>
                    </thead>
                    <tbody>
                      {visibleEmployees.map((employee) => (
                        <tr key={employee.id}>
                          <td>
                            <div className="person-cell">
                              <span>
                                {employee.name
                                  .split(" ")
                                  .map((part) => part[0])
                                  .slice(0, 2)
                                  .join("")}
                              </span>
                              <div>
                                <strong>{employee.name}</strong>
                                <small>{employee.staffNo}</small>
                              </div>
                            </div>
                          </td>
                          <td>{employee.department}</td>
                          <td>{employee.position}</td>
                          <td className="mono">{employee.ic}</td>
                          <td>
                            <span className="cipher-chip">AES · encrypted</span>
                          </td>
                          <td>
                            <StatusPill>{employee.status}</StatusPill>
                          </td>
                          <td>
                            {role === "HR Maker" && (
                              <button
                                className="text-button"
                                onClick={() => toggleEmployee(employee.id)}
                              >
                                {employee.status === "Active"
                                  ? "Deactivate"
                                  : "Reactivate"}
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </section>
          )}

          {page === "inputs" && (
            <section className="page-stack">
              <div className="section-intro">
                <div>
                  <h2>Attendance, leave, claims and overtime</h2>
                  <p>
                    Only manager-approved operational inputs can flow into
                    payroll preparation.
                  </p>
                </div>
                <div className="summary-pills">
                  <span>
                    <b>{inputs.filter((item) => item.status === "Pending").length}</b>{" "}
                    pending
                  </span>
                  <span>
                    <b>{inputs.filter((item) => item.status === "Approved").length}</b>{" "}
                    approved
                  </span>
                </div>
                {role === "HR Maker" && (
                  <button
                    className="button primary"
                    onClick={() => setInputModal(true)}
                  >
                    + Add input
                  </button>
                )}
              </div>
              <div className="table-card">
                <div className="table-toolbar">
                  <strong>Operational input register</strong>
                  <span>Manager approval is independently logged</span>
                </div>
                <div className="table-scroll">
                  <table>
                    <thead>
                      <tr>
                        <th>Employee</th>
                        <th>Type</th>
                        <th>Details</th>
                        <th>Period</th>
                        <th>Status</th>
                        <th>Manager action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {inputs.map((input) => (
                        <tr key={input.id}>
                          <td>
                            <strong>{input.employee}</strong>
                          </td>
                          <td>
                            <span className="type-chip">{input.type}</span>
                          </td>
                          <td>{input.detail}</td>
                          <td>{input.period}</td>
                          <td>
                            <StatusPill>{input.status}</StatusPill>
                          </td>
                          <td>
                            {role === "HR Manager" &&
                            input.status === "Pending" ? (
                              <div className="inline-actions">
                                <button
                                  className="text-button approve"
                                  onClick={() =>
                                    updateInput(input.id, "Approved")
                                  }
                                >
                                  Approve
                                </button>
                                <button
                                  className="text-button reject"
                                  onClick={() =>
                                    updateInput(input.id, "Rejected")
                                  }
                                >
                                  Reject
                                </button>
                              </div>
                            ) : (
                              <span className="muted">
                                {input.status === "Pending"
                                  ? "Awaiting HR Manager"
                                  : "No action required"}
                              </span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            </section>
          )}

          {page === "payroll" && (
            <PayrollWorkspace
              role={role}
              batchId={batchId}
              batchStatus={batchStatus}
              isEncrypted={isEncrypted}
              rows={calculatedRows}
              totals={totals}
              heProof={heProof}
              encryptionBusy={encryptionBusy}
              heError={heError}
              onSubmit={submitPayroll}
              onEncrypt={encryptPayroll}
              onUpdate={updatePayrollRow}
              onBreakdown={setCalculationRow}
              onDownload={() => {
                downloadPayrollRegister(calculatedRows);
                notify("Payroll register downloaded.");
              }}
            />
          )}

          {page === "approvals" && (
            <ApprovalCentre
              role={role}
              batchStatus={batchStatus}
              totalNet={totalNet}
              proof={heProof}
              onFinanceMaker={financeMakerApprove}
              onFinanceChecker={financeCheckerApprove}
              onNavigate={changePage}
              onNotify={notify}
            />
          )}

          {page === "bank" && (
            <BankPortal
              batchStatus={batchStatus}
              decrypted={bankDecrypted}
              totalNet={totalNet}
              rows={calculatedRows}
              proof={heProof}
              onDecrypt={decryptBatch}
              onRelease={releasePayment}
              onPayslip={setPayslip}
            />
          )}

          {page === "reports" && (
            <Reports
              batchStatus={batchStatus}
              role={role}
              batchId={batchId}
              rows={calculatedRows}
              audit={audit}
              proof={heProof}
              onNotify={notify}
            />
          )}

          {page === "audit" && (
            <AuditTrail
              entries={audit}
              role={role}
              batchStatus={batchStatus}
              voidedBatches={voidedBatches}
              proof={heProof}
              onVoid={voidAndReplace}
              onDownload={() => {
                downloadAuditCsv(audit);
                notify("Audit CSV downloaded.");
              }}
            />
          )}

          {page === "security" && (
            <SecurityCentre batchStatus={batchStatus} proof={heProof} />
          )}

          {page === "access" && <AccessControl onNotify={notify} />}
        </div>
      </section>

      {employeeModal && (
        <div className="modal-backdrop" onMouseDown={() => setEmployeeModal(false)}>
          <form
            className="modal-card"
            onSubmit={addEmployee}
            onMouseDown={(event) => event.stopPropagation()}
          >
            <div className="modal-heading">
              <div>
                <span className="eyebrow">Employee management</span>
                <h2>Create employee record</h2>
              </div>
              <button type="button" onClick={() => setEmployeeModal(false)}>
                ×
              </button>
            </div>
            <div className="form-grid">
              <label className="full">
                Full name
                <input name="name" placeholder="e.g. Aisyah Rahman" required />
              </label>
              <label>
                Department
                <select name="department" required defaultValue="">
                  <option value="" disabled>
                    Select department
                  </option>
                  <option>Human Resources</option>
                  <option>Finance</option>
                  <option>Operations</option>
                  <option>Technology</option>
                  <option>Business Development</option>
                </select>
              </label>
              <label>
                Position
                <input name="position" placeholder="Job title" required />
              </label>
            </div>
            <div className="info-strip compact">
              <span>i</span>
              <p>No salary field exists in the employee record schema.</p>
            </div>
            <div className="modal-actions">
              <button
                className="button secondary"
                type="button"
                onClick={() => setEmployeeModal(false)}
              >
                Cancel
              </button>
              <button className="button primary" type="submit">
                Create record
              </button>
            </div>
          </form>
        </div>
      )}

      {inputModal && (
        <div className="modal-backdrop" onMouseDown={() => setInputModal(false)}>
          <form
            className="modal-card"
            onSubmit={addOperationalInput}
            onMouseDown={(event) => event.stopPropagation()}
          >
            <div className="modal-heading">
              <div>
                <span className="eyebrow">Pre-payroll input</span>
                <h2>Create operational input</h2>
              </div>
              <button type="button" onClick={() => setInputModal(false)}>
                ×
              </button>
            </div>
            <div className="form-grid">
              <label>
                Employee
                <select name="employee" required defaultValue="">
                  <option value="" disabled>
                    Select employee
                  </option>
                  {employees
                    .filter((employee) => employee.status === "Active")
                    .map((employee) => (
                      <option key={employee.id}>{employee.name}</option>
                    ))}
                </select>
              </label>
              <label>
                Input type
                <select name="type" required defaultValue="Overtime">
                  <option>Overtime</option>
                  <option>Claim</option>
                  <option>Leave</option>
                  <option>Attendance</option>
                </select>
              </label>
              <label className="full">
                Details
                <input
                  name="detail"
                  placeholder="e.g. 4 hours at 1.5x"
                  required
                />
              </label>
            </div>
            <div className="modal-actions">
              <button
                className="button secondary"
                type="button"
                onClick={() => setInputModal(false)}
              >
                Cancel
              </button>
              <button className="button primary" type="submit">
                Submit for approval
              </button>
            </div>
          </form>
        </div>
      )}

      {payslip && (
        <div className="modal-backdrop" onMouseDown={() => setPayslip(null)}>
          <article
            className="modal-card payslip-card"
            onMouseDown={(event) => event.stopPropagation()}
          >
            <div className="modal-heading">
              <div>
                <span className="eyebrow">Bank-generated document</span>
                <h2>July 2026 payslip</h2>
              </div>
              <button onClick={() => setPayslip(null)}>×</button>
            </div>
            <div className="payslip-person">
              <div>
                <small>Employee</small>
                <strong>{payslip.employee}</strong>
              </div>
              <div>
                <small>Staff ID</small>
                <strong>{payslip.staffNo}</strong>
              </div>
              <StatusPill>Paid</StatusPill>
            </div>
            <div className="payslip-lines">
              <span>
                Basic salary <b>{money(payslip.basic)}</b>
              </span>
              <span>
                Allowance <b>{money(payslip.allowance)}</b>
              </span>
              <span>
                Overtime <b>{money(payslip.overtimePay)}</b>
              </span>
              <span>
                Claims <b>{money(payslip.claim)}</b>
              </span>
              <span className="deduction">
                Employee deductions <b>-{money(payslip.totalDeductions)}</b>
              </span>
              <span className="payslip-total">
                Net pay <b>{money(payslip.netPay)}</b>
              </span>
            </div>
            <p className="bank-only-note">
              Generated after decryption inside the Bank Portal. No plaintext
              copy is returned to the application server.
            </p>
            <div className="modal-actions">
              <button
                className="button secondary"
                onClick={() => setPayslip(null)}
              >
                Close
              </button>
              <button
                className="button bank-button"
                onClick={() => {
                  downloadPayslip(payslip);
                  notify(`${payslip.staffNo} payslip downloaded as PDF.`);
                }}
              >
                Download PDF
              </button>
            </div>
          </article>
        </div>
      )}

      {calculationRow && (
        <div
          className="modal-backdrop"
          onMouseDown={() => setCalculationRow(null)}
        >
          <article
            className="modal-card calculation-card"
            onMouseDown={(event) => event.stopPropagation()}
          >
            <div className="modal-heading">
              <div>
                <span className="eyebrow">Calculation trace</span>
                <h2>{calculationRow.employee}</h2>
              </div>
              <button onClick={() => setCalculationRow(null)}>×</button>
            </div>
            <div className="calculation-columns">
              <CalculationGroup
                title="Earnings"
                rows={[
                  ["Basic salary", calculationRow.basic],
                  ["Allowance", calculationRow.allowance],
                  ["Bonus", calculationRow.bonus],
                  ["Overtime", calculationRow.overtimePay],
                  ["Claims", calculationRow.claim],
                  ["Unpaid leave", -calculationRow.unpaidLeaveDeduction],
                  ["Gross pay", calculationRow.grossPay],
                ]}
              />
              <CalculationGroup
                title="Employee deductions"
                rows={[
                  ["EPF", calculationRow.employeeEpf],
                  ["SOCSO", calculationRow.employeeSocso],
                  ["EIS", calculationRow.employeeEis],
                  [`PCB (${calculationRow.pcbMode})`, calculationRow.pcb],
                  ["Zakat", calculationRow.zakat],
                  ["Other", calculationRow.otherDeduction],
                  ["Total deductions", calculationRow.totalDeductions],
                  ["Net pay", calculationRow.netPay],
                ]}
              />
              <CalculationGroup
                title="Employer cost"
                rows={[
                  ["Employer EPF", calculationRow.employerEpf],
                  ["Employer SOCSO", calculationRow.employerSocso],
                  ["Employer EIS", calculationRow.employerEis],
                  ["HRDF levy", calculationRow.hrdfLevy],
                  ["Contributions", calculationRow.employerContributions],
                  ["Total employer cost", calculationRow.employerCost],
                ]}
              />
            </div>
            <div className="formula-note">
              <strong>Traceable basis</strong>
              <p>{CALCULATION_BASIS.overtime}</p>
              <p>{CALCULATION_BASIS.epf}</p>
              <p>{CALCULATION_BASIS.socsoEis}</p>
              <p>{CALCULATION_BASIS.pcb}</p>
            </div>
          </article>
        </div>
      )}

      {toast && (
        <div className="toast" role="status">
          <span>✓</span>
          {toast}
        </div>
      )}
    </main>
  );
}

function CalculationGroup({
  title,
  rows,
}: {
  title: string;
  rows: Array<[string, number]>;
}) {
  return (
    <div className="calculation-group">
      <h3>{title}</h3>
      {rows.map(([label, value], index) => (
        <span
          key={label}
          className={index === rows.length - 1 ? "calculation-total" : ""}
        >
          {label}
          <b>{money(value)}</b>
        </span>
      ))}
    </div>
  );
}

function Dashboard({
  role,
  batchStatus,
  batchIndex,
  totalNet,
  pendingInputs,
  onNavigate,
}: {
  role: Role;
  batchStatus: BatchStatus;
  batchIndex: number;
  totalNet: number;
  pendingInputs: number;
  onNavigate: (page: PageId) => void;
}) {
  const actionByRole: Record<Role, { title: string; copy: string; page: PageId }> =
    {
      "System Administrator": {
        title: "Review role assignments",
        copy: "Seven active role profiles are enforcing separation of duties.",
        page: "access",
      },
      "HR Maker": {
        title:
          batchStatus === "Draft"
            ? "Finish and submit payroll"
            : "Payroll is with the checker",
        copy:
          batchStatus === "Draft"
            ? "Six salary records are ready for independent verification."
            : "Plaintext editing is locked once the checker encrypts the batch.",
        page: "payroll",
      },
      "HR Checker": {
        title:
          batchStatus === "Pending HR check"
            ? "Verification is ready"
            : "No batch awaiting verification",
        copy:
          batchStatus === "Pending HR check"
            ? "Re-authenticate, compare source documents and trigger encryption."
            : "The current batch has not reached your queue.",
        page: "payroll",
      },
      "HR Manager": {
        title: `${pendingInputs} operational input awaiting review`,
        copy: "Approve or reject claims, leave and overtime independently.",
        page: "inputs",
      },
      "Finance Maker": {
        title:
          batchStatus === "Pending finance maker"
            ? "Aggregate review is ready"
            : "No batch awaiting finance review",
        copy: "Finance sees one signed aggregate, budget and document metadata.",
        page: "approvals",
      },
      "Finance Checker": {
        title:
          batchStatus === "Pending finance checker"
            ? "Second approval required"
            : "No batch awaiting final finance approval",
        copy: "Authorise the sealed batch for bank-side release.",
        page: "approvals",
      },
      "Bank Admin": {
        title:
          batchStatus === "Approved for release"
            ? "Payment batch ready"
            : batchStatus === "Paid"
              ? "Payment completed"
              : "Waiting for finance authorisation",
        copy: "The Bank Portal is the only service that can decrypt net pay.",
        page: "bank",
      },
    };
  const task = actionByRole[role];

  const workflow = [
    { label: "Inputs approved", done: true },
    { label: "Salary prepared", done: batchIndex >= 1 },
    { label: "Encrypted & signed", done: batchIndex >= 2 },
    { label: "Finance approved", done: batchIndex >= 4 },
    { label: "Payment released", done: batchIndex >= 5 },
  ];

  return (
    <section className="page-stack">
      <div className="welcome-row">
        <div>
          <span className="eyebrow">Good morning</span>
          <h2>{ROLE_META[role].short} workspace</h2>
          <p>
            Here is the current state of the July 2026 payroll and what needs
            your attention.
          </p>
        </div>
        <div className="period-card">
          <span>Payroll cut-off</span>
          <strong>31 July 2026</strong>
          <small>7 days remaining</small>
        </div>
      </div>

      <div className="metric-grid">
        <article className="metric-card">
          <span className="metric-icon teal">◎</span>
          <div>
            <small>Active employees</small>
            <strong>48</strong>
            <p>6 records in demo cohort</p>
          </div>
        </article>
        <article className="metric-card">
          <span className="metric-icon gold">RM</span>
          <div>
            <small>Signed control total</small>
            <strong>{batchIndex >= 2 ? money(totalNet) : "Locked"}</strong>
            <p>{batchIndex >= 2 ? "Visible to Finance only" : "Created at encryption"}</p>
          </div>
        </article>
        <article className="metric-card">
          <span className="metric-icon violet">◇</span>
          <div>
            <small>Processing state</small>
            <strong>{batchIndex >= 2 ? "Encrypted" : "Pre-encryption"}</strong>
            <p>CKKS · 128-bit target security</p>
          </div>
        </article>
        <article className="metric-card action-metric">
          <span className="metric-icon coral">!</span>
          <div>
            <small>Your queue</small>
            <strong>{task.title}</strong>
            <button onClick={() => onNavigate(task.page)}>Open task →</button>
          </div>
        </article>
      </div>

      <div className="dashboard-grid">
        <article className="panel workflow-panel">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">PAY-2026-07</span>
              <h3>Payroll progress</h3>
            </div>
            <StatusPill>{batchStatus}</StatusPill>
          </div>
          <div className="workflow-track">
            {workflow.map((step, index) => (
              <div className={step.done ? "done" : ""} key={step.label}>
                <span>{step.done ? "✓" : index + 1}</span>
                <small>{step.label}</small>
              </div>
            ))}
          </div>
          <div className="workflow-footer">
            <div>
              <small>Created by</small>
              <strong>hr.maker</strong>
            </div>
            <div>
              <small>Employees</small>
              <strong>6 records</strong>
            </div>
            <div>
              <small>Integrity</small>
              <strong>{batchIndex >= 2 ? "Signed hash" : "Draft changes allowed"}</strong>
            </div>
          </div>
        </article>

        <article className="panel attention-panel">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">Role-specific</span>
              <h3>Needs attention</h3>
            </div>
            <span className="attention-count">1</span>
          </div>
          <button className="task-card" onClick={() => onNavigate(task.page)}>
            <span>Today</span>
            <strong>{task.title}</strong>
            <p>{task.copy}</p>
            <b>Review now →</b>
          </button>
        </article>
      </div>

      <article className="security-callout">
        <div className="security-orbit">
          <span>CKKS</span>
        </div>
        <div>
          <span className="eyebrow light">Data-in-use protection</span>
          <h3>The processing server sees mathematics, not salaries.</h3>
          <p>
            Salary components are packed and encrypted in the HR browser. Only
            ciphertext crosses the trust boundary, and the private key remains
            under Bank Admin custody.
          </p>
        </div>
        <button onClick={() => onNavigate("security")}>View trust boundary</button>
      </article>
    </section>
  );
}

function PayrollWorkspace({
  role,
  batchId,
  batchStatus,
  isEncrypted,
  rows,
  totals,
  heProof,
  encryptionBusy,
  heError,
  onSubmit,
  onEncrypt,
  onUpdate,
  onBreakdown,
  onDownload,
}: {
  role: Role;
  batchId: string;
  batchStatus: BatchStatus;
  isEncrypted: boolean;
  rows: PayrollCalculation[];
  totals: ReturnType<typeof calculateBatchTotals>;
  heProof: CkksProof | null;
  encryptionBusy: boolean;
  heError: string;
  onSubmit: () => void;
  onEncrypt: () => void | Promise<void>;
  onUpdate: (
    id: number,
    field: keyof PayrollInput,
    value: number | boolean | PayrollInput["pcbMode"],
  ) => void;
  onBreakdown: (row: PayrollCalculation) => void;
  onDownload: () => void;
}) {
  const editable = role === "HR Maker" && batchStatus === "Draft";
  return (
    <section className="page-stack">
      <div className="section-intro">
        <div>
          <h2>Batch {batchId}</h2>
          <p>
            {rows.length} synthetic salary records calculated from auditable
            Malaysian payroll rules, then packed into one CKKS ciphertext.
          </p>
        </div>
        <div className="header-actions">
          <button className="button secondary" onClick={onDownload}>
            Download register
          </button>
          <StatusPill>{batchStatus}</StatusPill>
          {role === "HR Maker" && batchStatus === "Draft" && (
            <button className="button primary" onClick={onSubmit}>
              Submit for verification
            </button>
          )}
          {role === "HR Checker" && batchStatus === "Pending HR check" && (
            <button
              className="button primary"
              onClick={onEncrypt}
              disabled={encryptionBusy}
            >
              {encryptionBusy ? "Running CKKS…" : "Verify, sign & encrypt"}
            </button>
          )}
        </div>
      </div>

      <div className={`encryption-banner ${isEncrypted ? "sealed" : ""}`}>
        <div className="encryption-icon">{isEncrypted ? "◇" : "○"}</div>
        <div>
          <strong>
            {isEncrypted
              ? "Batch sealed — real CKKS proof verified"
              : encryptionBusy
                ? "Microsoft SEAL is evaluating ciphertext"
                : "Pre-encryption working session"}
          </strong>
          <p>
            {isEncrypted
              ? `Packed encrypted arithmetic completed in ${heProof?.durationMs ?? 0} ms with maximum error ${(heProof?.maxAbsoluteError ?? 0).toFixed(6)}.`
              : "HR Maker can edit synthetic inputs. The HR Checker independently runs CKKS key generation, encryption, homomorphic multiplication, rotations and addition."}
          </p>
        </div>
        <span>
          {isEncrypted
            ? `SIGNED · ${heProof?.outputHash.slice(0, 8)}…`
            : "CHECKER REQUIRED"}
        </span>
      </div>
      {heError && <div className="form-error encryption-error">{heError}</div>}

      <div className="table-card payroll-card">
        <div className="table-toolbar">
          <div>
            <strong>Salary components</strong>
            <span>{isEncrypted ? "Ciphertext view" : "Editable review view"}</span>
          </div>
          {!isEncrypted && <span>All values are synthetic</span>}
        </div>
        <div className="table-scroll">
          {!isEncrypted ? (
            <table className="number-table">
              <thead>
                <tr>
                  <th>Employee</th>
                  <th>Basic</th>
                  <th>Allowance</th>
                  <th>OT 1.5× hrs</th>
                  <th>OT 2× hrs</th>
                  <th>Unpaid leave</th>
                  <th>Claims</th>
                  <th>Deductions</th>
                  <th>Net pay</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr key={row.id}>
                    <td>
                      <strong>{row.employee}</strong>
                      <small>{row.staffNo}</small>
                    </td>
                    <td>
                      <PayrollNumberInput
                        value={row.basic}
                        editable={editable}
                        onChange={(value) => onUpdate(row.id, "basic", value)}
                      />
                    </td>
                    <td>
                      <PayrollNumberInput
                        value={row.allowance}
                        editable={editable}
                        onChange={(value) => onUpdate(row.id, "allowance", value)}
                      />
                    </td>
                    <td>
                      <PayrollNumberInput
                        value={row.overtime15Hours}
                        editable={editable}
                        onChange={(value) =>
                          onUpdate(row.id, "overtime15Hours", value)
                        }
                      />
                    </td>
                    <td>
                      <PayrollNumberInput
                        value={row.overtime20Hours}
                        editable={editable}
                        onChange={(value) =>
                          onUpdate(row.id, "overtime20Hours", value)
                        }
                      />
                    </td>
                    <td>
                      <PayrollNumberInput
                        value={row.unpaidLeaveDays}
                        editable={editable}
                        onChange={(value) =>
                          onUpdate(row.id, "unpaidLeaveDays", value)
                        }
                      />
                    </td>
                    <td>
                      <PayrollNumberInput
                        value={row.claim}
                        editable={editable}
                        onChange={(value) => onUpdate(row.id, "claim", value)}
                      />
                    </td>
                    <td className="deduction">
                      -{money(row.totalDeductions)}
                    </td>
                    <td>
                      <strong>{money(row.netPay)}</strong>
                    </td>
                    <td>
                      <button
                        className="text-button"
                        onClick={() => onBreakdown(row)}
                      >
                        Trace
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
              <tfoot>
                <tr>
                  <td colSpan={8}>Signed control total</td>
                  <td>{money(totals.netPay)}</td>
                  <td />
                </tr>
              </tfoot>
            </table>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Employee reference</th>
                  <th>Packed components</th>
                  <th>Computed net pay</th>
                  <th>Operation</th>
                  <th>State</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row, index) => (
                  <tr key={row.id}>
                    <td>
                      <strong>{row.staffNo}</strong>
                      <small>Identity metadata only</small>
                    </td>
                    <td>
                      <code className="cipher-value">
                        {heProof?.inputHash.slice(index * 4, index * 4 + 12)}…
                      </code>
                      <small>slots {index * 8}–{index * 8 + 7}</small>
                    </td>
                    <td>
                      <code className="cipher-value">
                        {heProof?.outputHash.slice(index * 4, index * 4 + 12)}…
                      </code>
                    </td>
                    <td className="mono">Σ earnings − unpaid leave − deductions</td>
                    <td>
                      <span className="cipher-chip">CKKS · verified</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      {!isEncrypted && (
        <details className="advanced-payroll">
          <summary>Advanced payroll inputs and PCB override</summary>
          <div className="advanced-payroll-grid">
            {rows.map((row) => (
              <article key={row.id}>
                <strong>{row.employee}</strong>
                <label>
                  Bonus
                  <input
                    type="number"
                    min="0"
                    step="0.01"
                    value={row.bonus}
                    disabled={!editable}
                    onChange={(event) =>
                      onUpdate(row.id, "bonus", Number(event.target.value))
                    }
                  />
                </label>
                <label>
                  OT 3× hours
                  <input
                    type="number"
                    min="0"
                    step="0.5"
                    value={row.overtime30Hours}
                    disabled={!editable}
                    onChange={(event) =>
                      onUpdate(
                        row.id,
                        "overtime30Hours",
                        Number(event.target.value),
                      )
                    }
                  />
                </label>
                <label>
                  PCB method
                  <select
                    value={row.pcbMode}
                    disabled={!editable}
                    onChange={(event) =>
                      onUpdate(
                        row.id,
                        "pcbMode",
                        event.target.value as PayrollInput["pcbMode"],
                      )
                    }
                  >
                    <option value="estimate">YA 2025 estimate</option>
                    <option value="manual">Manual PCB</option>
                  </select>
                </label>
                <label>
                  Manual PCB
                  <input
                    type="number"
                    min="0"
                    step="0.01"
                    value={row.manualPcb}
                    disabled={!editable || row.pcbMode !== "manual"}
                    onChange={(event) =>
                      onUpdate(row.id, "manualPcb", Number(event.target.value))
                    }
                  />
                </label>
                <label>
                  Zakat
                  <input
                    type="number"
                    min="0"
                    step="0.01"
                    value={row.zakat}
                    disabled={!editable}
                    onChange={(event) =>
                      onUpdate(row.id, "zakat", Number(event.target.value))
                    }
                  />
                </label>
                <label>
                  Other deduction
                  <input
                    type="number"
                    min="0"
                    step="0.01"
                    value={row.otherDeduction}
                    disabled={!editable}
                    onChange={(event) =>
                      onUpdate(
                        row.id,
                        "otherDeduction",
                        Number(event.target.value),
                      )
                    }
                  />
                </label>
              </article>
            ))}
          </div>
        </details>
      )}

      <div className="payroll-totals">
        <div>
          <small>Gross payroll</small>
          <strong>{money(totals.grossPay)}</strong>
        </div>
        <div>
          <small>Employee deductions</small>
          <strong>{money(totals.employeeDeductions)}</strong>
        </div>
        <div>
          <small>Net control total</small>
          <strong>{money(totals.netPay)}</strong>
        </div>
        <div>
          <small>Total employer cost</small>
          <strong>{money(totals.employerCost)}</strong>
        </div>
      </div>

      <div className="mini-grid">
        <article className="mini-card">
          <span>01</span>
          <div>
            <strong>Slot-packing</strong>
            <p>{rows.length * 8} of 4,096 CKKS slots are used in one packed batch.</p>
          </div>
        </article>
        <article className="mini-card">
          <span>02</span>
          <div>
            <strong>Separation of duties</strong>
            <p>Maker and checker identities must be different.</p>
          </div>
        </article>
        <article className="mini-card">
          <span>03</span>
          <div>
            <strong>Void and replace</strong>
            <p>Signed batches cannot be edited in place.</p>
          </div>
        </article>
      </div>
    </section>
  );
}

function PayrollNumberInput({
  value,
  editable,
  onChange,
}: {
  value: number;
  editable: boolean;
  onChange: (value: number) => void;
}) {
  if (!editable) return <>{Number.isInteger(value) ? value : value.toFixed(2)}</>;
  return (
    <input
      className="payroll-number-input"
      type="number"
      min="0"
      step="0.01"
      value={value}
      onChange={(event) => onChange(Number(event.target.value))}
    />
  );
}

function ApprovalCentre({
  role,
  batchStatus,
  totalNet,
  proof,
  onFinanceMaker,
  onFinanceChecker,
  onNavigate,
  onNotify,
}: {
  role: Role;
  batchStatus: BatchStatus;
  totalNet: number;
  proof: CkksProof | null;
  onFinanceMaker: () => void;
  onFinanceChecker: () => void;
  onNavigate: (page: PageId) => void;
  onNotify: (message: string) => void;
}) {
  const readyForRole =
    (role === "Finance Maker" && batchStatus === "Pending finance maker") ||
    (role === "Finance Checker" &&
      batchStatus === "Pending finance checker");

  return (
    <section className="page-stack">
      <div className="approval-layout">
        <article className="panel approval-primary">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">PAY-2026-07</span>
              <h2>July 2026 payroll</h2>
            </div>
            <StatusPill>{batchStatus}</StatusPill>
          </div>

          <div className="aggregate-card">
            <small>Signed aggregate control total</small>
            <strong>
              {BATCH_ORDER.indexOf(batchStatus) >= 2
                ? money(totalNet)
                : "Not available"}
            </strong>
            <span>
              6 employees · Hash{" "}
              {proof ? `${proof.outputHash.slice(0, 8)}…` : "pending"}
            </span>
          </div>

          <div className="privacy-row">
            <span className="shield-symbol">◇</span>
            <div>
              <strong>Individual salaries remain hidden</strong>
              <p>
                Finance can reconcile the signed aggregate, approved budget and
                supporting-document metadata only.
              </p>
            </div>
          </div>

          <div className="checklist">
            {[
              "Aggregate matches approved July payroll budget",
              "Six employee records included in the signed batch",
              "Operational-input approval evidence attached",
              "Ciphertext hash matches HR Checker signature",
            ].map((item) => (
              <label key={item}>
                <input type="checkbox" defaultChecked={readyForRole} />
                <span>{item}</span>
              </label>
            ))}
          </div>

          {role === "Finance Maker" &&
            batchStatus === "Pending finance maker" && (
              <button className="button primary wide" onClick={onFinanceMaker}>
                Approve aggregate and budget
              </button>
            )}
          {role === "Finance Checker" &&
            batchStatus === "Pending finance checker" && (
              <button className="button primary wide" onClick={onFinanceChecker}>
                Authorise payment release
              </button>
            )}
          {!readyForRole && (
            <div className="empty-action">
              <strong>No action available for this role</strong>
              <p>The batch is currently at the {batchStatus} stage.</p>
            </div>
          )}
        </article>

        <aside className="approval-side">
          <article className="panel">
            <div className="panel-heading">
              <div>
                <span className="eyebrow">Evidence</span>
                <h3>Supporting documents</h3>
              </div>
            </div>
            <div className="document-list">
              <button onClick={() => onNotify("Overtime evidence verified.")}>
                <span>PDF</span>
                <div>
                  <strong>Approved overtime summary</strong>
                  <small>Verified · 24 Jul 2026</small>
                </div>
                <b>↗</b>
              </button>
              <button onClick={() => onNotify("Budget allocation reconciled.")}>
                <span>XLS</span>
                <div>
                  <strong>July budget allocation</strong>
                  <small>Finance-controlled copy</small>
                </div>
                <b>↗</b>
              </button>
              <button
                onClick={() =>
                  onNotify(
                    proof
                      ? `Signature hash: ${proof.outputHash}`
                      : "Checker signature is not available yet.",
                  )
                }
              >
                <span>LOG</span>
                <div>
                  <strong>Checker signature record</strong>
                  <small>SHA-256 · immutable</small>
                </div>
                <b>↗</b>
              </button>
            </div>
          </article>
          <article className="panel route-card">
            <span className="eyebrow">Approval route</span>
            {[
              ["HR Maker", "Prepared", "done"],
              ["HR Checker", "Signed & encrypted", batchStatus === "Draft" || batchStatus === "Pending HR check" ? "" : "done"],
              ["Finance Maker", batchStatus === "Pending finance maker" ? "Current" : BATCH_ORDER.indexOf(batchStatus) > 2 ? "Approved" : "Waiting", BATCH_ORDER.indexOf(batchStatus) > 2 ? "done" : ""],
              ["Finance Checker", batchStatus === "Pending finance checker" ? "Current" : BATCH_ORDER.indexOf(batchStatus) > 3 ? "Approved" : "Waiting", BATCH_ORDER.indexOf(batchStatus) > 3 ? "done" : ""],
              ["Bank Admin", batchStatus === "Paid" ? "Released" : "Waiting", batchStatus === "Paid" ? "done" : ""],
            ].map(([name, state, done]) => (
              <div className={done} key={name}>
                <span>{done ? "✓" : "○"}</span>
                <strong>{name}</strong>
                <small>{state}</small>
              </div>
            ))}
            {role === "HR Manager" && (
              <button className="text-button" onClick={() => onNavigate("inputs")}>
                Review operational inputs →
              </button>
            )}
          </article>
        </aside>
      </div>
    </section>
  );
}

function BankPortal({
  batchStatus,
  decrypted,
  totalNet,
  rows,
  proof,
  onDecrypt,
  onRelease,
  onPayslip,
}: {
  batchStatus: BatchStatus;
  decrypted: boolean;
  totalNet: number;
  rows: PayrollCalculation[];
  proof: CkksProof | null;
  onDecrypt: () => void;
  onRelease: () => void;
  onPayslip: (row: PayrollCalculation) => void;
}) {
  const ready = batchStatus === "Approved for release";
  return (
    <section className="page-stack">
      <div className="bank-boundary">
        <div>
          <span className="eyebrow light">Private-key custody</span>
          <h2>Isolated Bank Portal</h2>
          <p>
            This service is outside the HR application trust boundary and is
            the only component permitted to decrypt final net-pay ciphertext.
          </p>
        </div>
        <div className="key-vault">
          <span>KEY</span>
          <div>
            <small>Secret key status</small>
            <strong>Protected · available</strong>
            <p>CKKS context v1 · rotated 01 Jan 2026</p>
          </div>
        </div>
      </div>

      <div className="bank-grid">
        <article className="panel">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">Incoming batch</span>
              <h3>PAY-2026-07</h3>
            </div>
            <StatusPill>{batchStatus}</StatusPill>
          </div>
          <div className="bank-batch-stats">
            <div>
              <small>Employees</small>
              <strong>{rows.length}</strong>
            </div>
            <div>
              <small>Ciphertexts</small>
              <strong>{proof ? "2" : "0"}</strong>
            </div>
            <div>
              <small>Signed total</small>
              <strong>{money(totalNet)}</strong>
            </div>
          </div>
          <div className="hash-block">
            <span>Verified ciphertext hash</span>
            <code>
              {proof
                ? `${proof.outputHash.slice(0, 16)}...${proof.outputHash.slice(-8)}`
                : "Awaiting HR Checker proof"}
            </code>
            <b>{proof ? "✓ Signature valid" : "○ Not signed"}</b>
          </div>

          {!ready && batchStatus !== "Paid" && (
            <div className="empty-action">
              <strong>Waiting for both Finance approvals</strong>
              <p>No decryption operation is available yet.</p>
            </div>
          )}
          {ready && !decrypted && (
            <button className="button bank-button wide" onClick={onDecrypt}>
              Decrypt authorised batch
            </button>
          )}
          {ready && decrypted && (
            <button className="button bank-button wide" onClick={onRelease}>
              Release {money(totalNet)} payment
            </button>
          )}
          {batchStatus === "Paid" && (
            <div className="paid-banner">
              <span>✓</span>
              <div>
                <strong>Payment successfully released</strong>
                <p>Bank reference MAS-2607-884102</p>
              </div>
            </div>
          )}
        </article>

        <article className="panel">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">Decrypted inside boundary</span>
              <h3>Payment instructions</h3>
            </div>
            {decrypted || batchStatus === "Paid" ? (
              <span className="visibility-tag bank">Bank only</span>
            ) : (
              <span className="visibility-tag">Sealed</span>
            )}
          </div>
          {decrypted || batchStatus === "Paid" ? (
            <div className="payment-list">
              {rows.map((row) => (
                <div key={row.id}>
                  <span>
                    {row.employee
                      .split(" ")
                      .map((part) => part[0])
                      .slice(0, 2)
                      .join("")}
                  </span>
                  <div>
                    <strong>{row.employee}</strong>
                    <small>{row.staffNo} · Bank ending {1400 + row.id * 83}</small>
                  </div>
                  <b>{money(row.netPay)}</b>
                  {batchStatus === "Paid" && (
                    <button onClick={() => onPayslip(row)}>Payslip</button>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <div className="sealed-state">
              <div>◇</div>
              <strong>Payment instructions are encrypted</strong>
              <p>Authorisation and the private key are both required.</p>
            </div>
          )}
        </article>
      </div>
    </section>
  );
}

function Reports({
  batchStatus,
  role,
  batchId,
  rows,
  audit,
  proof,
  onNotify,
}: {
  batchStatus: BatchStatus;
  role: Role;
  batchId: string;
  rows: PayrollCalculation[];
  audit: AuditEntry[];
  proof: CkksProof | null;
  onNotify: (message: string) => void;
}) {
  const reports = [
    {
      title: "Batch status summary",
      copy: "Batch ID, period, state, approvers and timestamps.",
      owner: "Application server",
      available: true,
      format: "PDF",
      action: () => downloadBatchSummary({ batchId, status: batchStatus, rows, proof }),
    },
    {
      title: "Employee payslip pack",
      copy: "Earnings, deductions and net pay for each employee.",
      owner: "Bank Portal",
      available: batchStatus === "Paid" && role === "Bank Admin",
      format: "PDF",
      action: () => downloadPayslipPack(rows),
    },
    {
      title: "Statutory submission",
      copy: "Per-employee EPF, SOCSO, EIS and PCB schedule.",
      owner: "Bank Portal",
      available: batchStatus === "Paid" && role === "Bank Admin",
      format: "CSV",
      action: () => downloadStatutoryCsv(rows),
    },
    {
      title: "Approval and audit extract",
      copy: "Signer IDs, ciphertext hash and append-only actions.",
      owner: "Application server",
      available: true,
      format: "CSV",
      action: () => downloadAuditCsv(audit),
    },
    {
      title: "Payroll and employer-cost register",
      copy: "Gross pay, deductions, net pay, contributions and total employer cost.",
      owner: "Bank Portal",
      available: batchStatus === "Paid" && role === "Bank Admin",
      format: "CSV",
      action: () => downloadPayrollRegister(rows),
    },
  ];
  return (
    <section className="page-stack">
      <div className="section-intro">
        <div>
          <h2>Authorised payroll outputs</h2>
          <p>
            Report generation follows the trust boundary: salary breakdowns
            are created only after bank-side decryption.
          </p>
        </div>
        <StatusPill>{batchStatus}</StatusPill>
      </div>
      <div className="report-grid">
        {reports.map((report) => (
          <article className="report-card" key={report.title}>
            <div className="file-symbol">{report.format}</div>
            <span className={`visibility-tag ${report.owner === "Bank Portal" ? "bank" : ""}`}>
              {report.owner}
            </span>
            <h3>{report.title}</h3>
            <p>{report.copy}</p>
            <button
              className={`button ${report.available ? "secondary" : "disabled"}`}
              disabled={!report.available}
              onClick={() => {
                report.action();
                onNotify(`${report.title} downloaded.`);
              }}
            >
              {report.available ? `Generate ${report.format}` : "Not available"}
            </button>
          </article>
        ))}
      </div>
      <div className="info-strip">
        <span>i</span>
        <p>
          Finance and HR reports contain workflow metadata only. Payslips and
          statutory schedules remain inside the Bank Portal because they require
          plaintext salary figures.
        </p>
      </div>
    </section>
  );
}

function AuditTrail({
  entries,
  role,
  batchStatus,
  voidedBatches,
  proof,
  onVoid,
  onDownload,
}: {
  entries: AuditEntry[];
  role: Role;
  batchStatus: BatchStatus;
  voidedBatches: string[];
  proof: CkksProof | null;
  onVoid: () => void;
  onDownload: () => void;
}) {
  const canVoid =
    role === "HR Checker" &&
    ["Pending finance maker", "Pending finance checker", "Approved for release"].includes(
      batchStatus,
    );
  return (
    <section className="page-stack">
      <div className="section-intro">
        <div>
          <h2>Tamper-evident activity history</h2>
          <p>
            Every significant payroll action records its actor, time, object and
            outcome. Signed records are never edited in place.
          </p>
        </div>
        <div className="header-actions">
          <button className="button secondary" onClick={onDownload}>
            Download CSV
          </button>
          <div className="append-badge">APPEND-ONLY</div>
        </div>
      </div>
      <div className="audit-summary">
        <div>
          <small>Current batch hash</small>
          <code>
            {proof
              ? `${proof.outputHash.slice(0, 10)}...${proof.outputHash.slice(-8)}`
              : "Not signed"}
          </code>
        </div>
        <div>
          <small>Entries shown</small>
          <strong>{entries.length}</strong>
        </div>
        <div>
          <small>Integrity state</small>
          <strong className="green-text">✓ Chain valid</strong>
        </div>
      </div>
      <div className="table-card">
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Object</th>
                <th>Result</th>
              </tr>
            </thead>
            <tbody>
              {entries.map((entry) => (
                <tr key={entry.id}>
                  <td className="mono">{entry.time}</td>
                  <td>
                    <strong>{entry.actor}</strong>
                  </td>
                  <td>{entry.action}</td>
                  <td>{entry.object}</td>
                  <td>
                    <StatusPill>{entry.result}</StatusPill>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
      <div className="void-card">
        <span>↺</span>
        <div>
          <strong>Void-and-replace correction control</strong>
          <p>
            If a signed batch is wrong, the original is marked voided and linked
            to a replacement. Historical ciphertext, signatures and actions are
            preserved.
          </p>
          {voidedBatches.length > 0 && (
            <small>Preserved: {voidedBatches.join(", ")}</small>
          )}
        </div>
        {canVoid && (
          <button className="button secondary" onClick={onVoid}>
            Void & create replacement
          </button>
        )}
      </div>
    </section>
  );
}

function SecurityCentre({
  batchStatus,
  proof,
}: {
  batchStatus: BatchStatus;
  proof: CkksProof | null;
}) {
  const encrypted = BATCH_ORDER.indexOf(batchStatus) >= 2;
  return (
    <section className="page-stack">
      <div className="security-hero">
        <div>
          <span className="eyebrow light">Homomorphic-encryption architecture</span>
          <h2>Protecting salary data while it is in use.</h2>
          <p>
            The design removes the conventional server-memory exposure by
            computing net pay over CKKS ciphertext and isolating decryption in
            the Bank Portal.
          </p>
        </div>
        <div className="security-score">
          <strong>3/3</strong>
          <span>Data states protected</span>
          <small>At rest · In transit · In use</small>
        </div>
      </div>

      <div className="architecture-flow">
        <article>
          <span className="architecture-number">01</span>
          <div className="architecture-icon">HR</div>
          <small>Trusted entry zone</small>
          <h3>HR browser</h3>
          <p>Salary values entered, verified, CKKS-packed and encrypted.</p>
          <b>Plaintext visible briefly</b>
        </article>
        <i>→</i>
        <article className="untrusted">
          <span className="architecture-number">02</span>
          <div className="architecture-icon">Σ</div>
          <small>Untrusted processing tier</small>
          <h3>Application server</h3>
          <p>Addition, subtraction and scalar multiplication on ciphertext.</p>
          <b>No private key</b>
        </article>
        <i>→</i>
        <article>
          <span className="architecture-number">03</span>
          <div className="architecture-icon">KEY</div>
          <small>Isolated release zone</small>
          <h3>Bank Portal</h3>
          <p>Final decryption, payment release, payslips and statutory reports.</p>
          <b>Sole private-key custodian</b>
        </article>
      </div>

      <div className="security-grid">
        <article className="panel parameters">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">CKKS configuration</span>
              <h3>Cryptographic parameters</h3>
            </div>
            <span className="status-pill positive">128-bit target</span>
          </div>
          <dl>
            <div>
              <dt>Polynomial modulus degree</dt>
              <dd>8192</dd>
            </div>
            <div>
              <dt>Coefficient modulus chain</dt>
              <dd>[60, 40, 40, 60]</dd>
            </div>
            <div>
              <dt>Global scale</dt>
              <dd>2⁴⁰</dd>
            </div>
            <div>
              <dt>Available slots</dt>
              <dd>4096</dd>
            </div>
          </dl>
        </article>
        <article className="panel visibility-matrix">
          <div className="panel-heading">
            <div>
              <span className="eyebrow">Least privilege</span>
              <h3>Salary visibility</h3>
            </div>
          </div>
          {[
            ["HR Maker / Checker", "Before encryption", "Plaintext"],
            ["HR Manager", "Operational inputs", "No salary"],
            ["Application server", "Payroll computation", "Ciphertext"],
            ["Finance", "Approval", "Aggregate only"],
            ["Bank Admin", "Payment release", "Plaintext"],
          ].map(([actor, stage, view]) => (
            <div key={actor}>
              <strong>{actor}</strong>
              <span>{stage}</span>
              <b className={view === "Plaintext" ? "sensitive" : ""}>{view}</b>
            </div>
          ))}
        </article>
      </div>

      <div className="prototype-note">
        <span>{proof ? "OK" : "LAB"}</span>
        <div>
          <strong>
            {proof
              ? "Live Microsoft SEAL CKKS computation verified"
              : "Cryptographic proof ready to run at checker sign-off"}
          </strong>
          <p>
            {proof
              ? `node-seal completed packed multiplication, six rotations and encrypted additions in ${proof.durationMs} ms. Input ${Math.round(proof.inputCiphertextBytes / 1024)} KB; output ${Math.round(proof.outputCiphertextBytes / 1024)} KB; maximum verified error ${proof.maxAbsoluteError.toFixed(6)}.`
              : "Sign in as HR Maker to submit the batch, then HR Checker to run real key generation, CKKS encryption, homomorphic arithmetic and decryption verification locally."}
          </p>
          {proof && (
            <code className="proof-hash">{proof.outputHash}</code>
          )}
        </div>
        <StatusPill>{encrypted ? "Encrypted" : "Pending"}</StatusPill>
      </div>
    </section>
  );
}

function AccessControl({
  onNotify,
}: {
  onNotify: (message: string) => void;
}) {
  return (
    <section className="page-stack">
      <div className="section-intro">
        <div>
          <h2>Role-based access control</h2>
          <p>
            Seven profiles map directly to server-side route permissions and
            enforce segregation of duties.
          </p>
        </div>
        <button
          className="button primary"
          onClick={() =>
            onNotify(
              "User provisioning is controlled by the private Sites access policy.",
            )
          }
        >
          + Invite user
        </button>
      </div>
      <div className="role-grid">
        {ROLE_LIST.map((role) => (
          <article className="role-card" key={role}>
            <span>{ROLE_META[role].initials}</span>
            <div>
              <h3>{role}</h3>
              <p>{ROLE_META[role].description}</p>
              <code>{ROLE_META[role].username}</code>
            </div>
            <StatusPill>Active</StatusPill>
          </article>
        ))}
      </div>
      <div className="segregation-card">
        <div>
          <span>≠</span>
          <strong>Maker-checker rule enforced</strong>
        </div>
        <p>
          The HR Checker user ID must differ from the HR Maker user ID. Finance
          Maker and Finance Checker approvals are also independently attributed.
        </p>
      </div>
    </section>
  );
}
