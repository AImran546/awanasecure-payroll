"use client";

import { FormEvent, useMemo, useState } from "react";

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

type PayrollRow = {
  id: number;
  employee: string;
  staffNo: string;
  basic: number;
  allowance: number;
  overtime: number;
  claim: number;
  deductions: number;
};

type AuditEntry = {
  id: number;
  time: string;
  actor: string;
  action: string;
  object: string;
  result: "Success" | "Recorded" | "Pending";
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

const PAYROLL_ROWS: PayrollRow[] = [
  {
    id: 1,
    employee: "Maya Hassan",
    staffNo: "MAS-0041",
    basic: 4850,
    allowance: 450,
    overtime: 419.72,
    claim: 120,
    deductions: 712.22,
  },
  {
    id: 2,
    employee: "Faris Zakaria",
    staffNo: "MAS-0048",
    basic: 5600,
    allowance: 600,
    overtime: 0,
    claim: 460,
    deductions: 895.4,
  },
  {
    id: 3,
    employee: "Nur Aini",
    staffNo: "MAS-0052",
    basic: 4400,
    allowance: 350,
    overtime: 0,
    claim: 85,
    deductions: 741.6,
  },
  {
    id: 4,
    employee: "Daniel Wong",
    staffNo: "MAS-0057",
    basic: 6800,
    allowance: 700,
    overtime: 523.08,
    claim: 0,
    deductions: 1239.55,
  },
  {
    id: 5,
    employee: "Siti Hawa",
    staffNo: "MAS-0060",
    basic: 3900,
    allowance: 300,
    overtime: 0,
    claim: 140,
    deductions: 584.25,
  },
  {
    id: 6,
    employee: "Hafiz Rahman",
    staffNo: "MAS-0064",
    basic: 5900,
    allowance: 850,
    overtime: 0,
    claim: 285,
    deductions: 1024.9,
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

function netPay(row: PayrollRow) {
  return row.basic + row.allowance + row.overtime + row.claim - row.deductions;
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
  const [batchStatus, setBatchStatus] = useState<BatchStatus>("Draft");
  const [audit, setAudit] = useState(INITIAL_AUDIT);
  const [bankDecrypted, setBankDecrypted] = useState(false);
  const [employeeModal, setEmployeeModal] = useState(false);
  const [payslip, setPayslip] = useState<PayrollRow | null>(null);
  const [toast, setToast] = useState("");
  const [employeeSearch, setEmployeeSearch] = useState("");

  const totalNet = useMemo(
    () => PAYROLL_ROWS.reduce((sum, row) => sum + netPay(row), 0),
    [],
  );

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
    addAudit("hr.maker", "Submitted payroll batch", "PAY-2026-07");
    notify("Payroll batch sent to the HR Checker.");
  }

  function encryptPayroll() {
    if (role !== "HR Checker" || batchStatus !== "Pending HR check") return;
    setBatchStatus("Pending finance maker");
    addAudit(
      "hr.checker",
      "Verified, signed and encrypted batch",
      "PAY-2026-07 / SHA-256 9c4b...a18f",
    );
    notify("Salary data replaced with CKKS ciphertext envelopes.");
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
      "PAY-2026-07",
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
      "PAY-2026-07",
    );
    notify("Batch released to the isolated Bank Portal.");
  }

  function decryptBatch() {
    if (role !== "Bank Admin" || batchStatus !== "Approved for release") return;
    setBankDecrypted(true);
    addAudit("bank.admin", "Decrypted authorised batch", "PAY-2026-07");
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
      "PAY-2026-07 / 6 employees",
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

  function resetDemo() {
    setEmployees(INITIAL_EMPLOYEES);
    setInputs(INITIAL_INPUTS);
    setBatchStatus("Draft");
    setAudit(INITIAL_AUDIT);
    setBankDecrypted(false);
    setPayslip(null);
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
            <small>Server holds no private key</small>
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
            <button className="icon-button" aria-label="Notifications">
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
              batchStatus={batchStatus}
              isEncrypted={isEncrypted}
              totalNet={totalNet}
              onSubmit={submitPayroll}
              onEncrypt={encryptPayroll}
            />
          )}

          {page === "approvals" && (
            <ApprovalCentre
              role={role}
              batchStatus={batchStatus}
              totalNet={totalNet}
              onFinanceMaker={financeMakerApprove}
              onFinanceChecker={financeCheckerApprove}
              onNavigate={changePage}
            />
          )}

          {page === "bank" && (
            <BankPortal
              batchStatus={batchStatus}
              decrypted={bankDecrypted}
              totalNet={totalNet}
              onDecrypt={decryptBatch}
              onRelease={releasePayment}
              onPayslip={setPayslip}
            />
          )}

          {page === "reports" && (
            <Reports
              batchStatus={batchStatus}
              role={role}
              onNotify={notify}
            />
          )}

          {page === "audit" && <AuditTrail entries={audit} />}

          {page === "security" && (
            <SecurityCentre batchStatus={batchStatus} />
          )}

          {page === "access" && <AccessControl />}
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
                Overtime <b>{money(payslip.overtime)}</b>
              </span>
              <span>
                Claims <b>{money(payslip.claim)}</b>
              </span>
              <span className="deduction">
                Employee deductions <b>-{money(payslip.deductions)}</b>
              </span>
              <span className="payslip-total">
                Net pay <b>{money(netPay(payslip))}</b>
              </span>
            </div>
            <p className="bank-only-note">
              Generated after decryption inside the Bank Portal. No plaintext
              copy is returned to the application server.
            </p>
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
  batchStatus,
  isEncrypted,
  totalNet,
  onSubmit,
  onEncrypt,
}: {
  role: Role;
  batchStatus: BatchStatus;
  isEncrypted: boolean;
  totalNet: number;
  onSubmit: () => void;
  onEncrypt: () => void;
}) {
  return (
    <section className="page-stack">
      <div className="section-intro">
        <div>
          <h2>Batch PAY-2026-07</h2>
          <p>
            Six synthetic salary records, packed one ciphertext per employee
            after checker sign-off.
          </p>
        </div>
        <div className="header-actions">
          <StatusPill>{batchStatus}</StatusPill>
          {role === "HR Maker" && batchStatus === "Draft" && (
            <button className="button primary" onClick={onSubmit}>
              Submit for verification
            </button>
          )}
          {role === "HR Checker" && batchStatus === "Pending HR check" && (
            <button className="button primary" onClick={onEncrypt}>
              Verify, sign & encrypt
            </button>
          )}
        </div>
      </div>

      <div className={`encryption-banner ${isEncrypted ? "sealed" : ""}`}>
        <div className="encryption-icon">{isEncrypted ? "◇" : "○"}</div>
        <div>
          <strong>
            {isEncrypted
              ? "Batch sealed - plaintext removed"
              : "Pre-encryption working session"}
          </strong>
          <p>
            {isEncrypted
              ? "Salary cells below now represent CKKS ciphertext envelopes. The application tier has no decryption key."
              : "HR Maker and HR Checker can see synthetic salary figures until Verify & Sign. The checker must be a different user."}
          </p>
        </div>
        <span>{isEncrypted ? "SIGNED · 9c4b...a18f" : "CHECKER REQUIRED"}</span>
      </div>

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
                  <th>Overtime</th>
                  <th>Claims</th>
                  <th>Deductions</th>
                  <th>Net pay</th>
                </tr>
              </thead>
              <tbody>
                {PAYROLL_ROWS.map((row) => (
                  <tr key={row.id}>
                    <td>
                      <strong>{row.employee}</strong>
                      <small>{row.staffNo}</small>
                    </td>
                    <td>{money(row.basic)}</td>
                    <td>{money(row.allowance)}</td>
                    <td>{money(row.overtime)}</td>
                    <td>{money(row.claim)}</td>
                    <td className="deduction">-{money(row.deductions)}</td>
                    <td>
                      <strong>{money(netPay(row))}</strong>
                    </td>
                  </tr>
                ))}
              </tbody>
              <tfoot>
                <tr>
                  <td colSpan={6}>Control total</td>
                  <td>{money(totalNet)}</td>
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
                {PAYROLL_ROWS.map((row, index) => (
                  <tr key={row.id}>
                    <td>
                      <strong>{row.staffNo}</strong>
                      <small>Identity metadata only</small>
                    </td>
                    <td>
                      <code className="cipher-value">
                        ckks:Q{index + 4}8f...{row.id}c92
                      </code>
                    </td>
                    <td>
                      <code className="cipher-value">
                        ckks:N{index + 7}2a...{row.id}e04
                      </code>
                    </td>
                    <td className="mono">Σ earnings - Σ deductions</td>
                    <td>
                      <span className="cipher-chip">level 2 · valid</span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <div className="mini-grid">
        <article className="mini-card">
          <span>01</span>
          <div>
            <strong>Slot-packing</strong>
            <p>All salary components fit in one CKKS vector per employee.</p>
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

function ApprovalCentre({
  role,
  batchStatus,
  totalNet,
  onFinanceMaker,
  onFinanceChecker,
  onNavigate,
}: {
  role: Role;
  batchStatus: BatchStatus;
  totalNet: number;
  onFinanceMaker: () => void;
  onFinanceChecker: () => void;
  onNavigate: (page: PageId) => void;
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
            <span>6 employees · Hash 9c4b...a18f</span>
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
              <button>
                <span>PDF</span>
                <div>
                  <strong>Approved overtime summary</strong>
                  <small>Verified · 24 Jul 2026</small>
                </div>
                <b>↗</b>
              </button>
              <button>
                <span>XLS</span>
                <div>
                  <strong>July budget allocation</strong>
                  <small>Finance-controlled copy</small>
                </div>
                <b>↗</b>
              </button>
              <button>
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
  onDecrypt,
  onRelease,
  onPayslip,
}: {
  batchStatus: BatchStatus;
  decrypted: boolean;
  totalNet: number;
  onDecrypt: () => void;
  onRelease: () => void;
  onPayslip: (row: PayrollRow) => void;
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
              <strong>6</strong>
            </div>
            <div>
              <small>Ciphertexts</small>
              <strong>12</strong>
            </div>
            <div>
              <small>Signed total</small>
              <strong>{money(totalNet)}</strong>
            </div>
          </div>
          <div className="hash-block">
            <span>Verified ciphertext hash</span>
            <code>9c4b1a07e6d2f94...32d8a18f</code>
            <b>✓ Signature valid</b>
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
              {PAYROLL_ROWS.map((row) => (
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
                  <b>{money(netPay(row))}</b>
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
  onNotify,
}: {
  batchStatus: BatchStatus;
  role: Role;
  onNotify: (message: string) => void;
}) {
  const reports = [
    {
      title: "Batch status summary",
      copy: "Batch ID, period, state, approvers and timestamps.",
      owner: "Application server",
      available: true,
      format: "PDF",
    },
    {
      title: "Employee payslip pack",
      copy: "Earnings, deductions and net pay for each employee.",
      owner: "Bank Portal",
      available: batchStatus === "Paid" && role === "Bank Admin",
      format: "ZIP",
    },
    {
      title: "Statutory submission",
      copy: "Per-employee EPF, SOCSO, EIS and PCB schedule.",
      owner: "Bank Portal",
      available: batchStatus === "Paid" && role === "Bank Admin",
      format: "XLS",
    },
    {
      title: "Approval and audit extract",
      copy: "Signer IDs, ciphertext hash and append-only actions.",
      owner: "Application server",
      available: true,
      format: "CSV",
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
              onClick={() => onNotify(`${report.title} prepared for download.`)}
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

function AuditTrail({ entries }: { entries: AuditEntry[] }) {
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
        <div className="append-badge">APPEND-ONLY</div>
      </div>
      <div className="audit-summary">
        <div>
          <small>Current batch hash</small>
          <code>9c4b1a07...32d8a18f</code>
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
        </div>
      </div>
    </section>
  );
}

function SecurityCentre({ batchStatus }: { batchStatus: BatchStatus }) {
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
        <span>LAB</span>
        <div>
          <strong>Implementation boundary in this demonstrator</strong>
          <p>
            The role workflow, data visibility, approvals, audit history and
            bank release are interactive. CKKS ciphertexts are represented by a
            clearly marked adapter state in this web demonstration; the final
            PSM2 build should connect node-seal in the HR browser to a separate
            TenSEAL service for cryptographic benchmarking.
          </p>
        </div>
        <StatusPill>{encrypted ? "Encrypted" : "Pending"}</StatusPill>
      </div>
    </section>
  );
}

function AccessControl() {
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
        <button className="button primary">+ Invite user</button>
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
