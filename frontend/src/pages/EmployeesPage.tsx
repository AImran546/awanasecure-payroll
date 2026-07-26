import { useCallback, useEffect, useState } from "react";

import { Empty, ErrorBanner, Loading, Notice } from "../components/common";
import { api } from "../lib/api";
import type { Employee } from "../lib/types";
import { useAuth } from "../state/AuthContext";

interface EmployeeListing {
  items: Employee[];
  total: number;
  page: number;
  pages: number;
}

const BLANK = {
  employee_no: "",
  name: "",
  ic_number: "",
  position: "",
  department: "",
  email: "",
  bank_name: "",
  bank_account_number: "",
  hrdf_applicable: true,
};

export default function EmployeesPage() {
  const { hasRole } = useAuth();
  const canWrite = hasRole("hr_maker");

  const [listing, setListing] = useState<EmployeeListing | null>(null);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [form, setForm] = useState({ ...BLANK });
  const [showForm, setShowForm] = useState(false);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      setListing(
        await api.get<EmployeeListing>("/api/v1/employees", {
          page,
          per_page: 25,
          search: search || undefined,
        }),
      );
      setError(null);
    } catch (caught) {
      setError(caught);
    } finally {
      setLoading(false);
    }
  }, [page, search]);

  useEffect(() => {
    void load();
  }, [load]);

  const create = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post("/api/v1/employees", {
        ...form,
        email: form.email || undefined,
        bank_name: form.bank_name || undefined,
        bank_account_number: form.bank_account_number || undefined,
      });
      setForm({ ...BLANK });
      setShowForm(false);
      await load();
    } catch (caught) {
      setError(caught);
    } finally {
      setBusy(false);
    }
  };

  const setActive = async (employee: Employee, active: boolean) => {
    setError(null);
    try {
      await api.post(
        `/api/v1/employees/${employee.id}/${active ? "activate" : "deactivate"}`,
        active ? {} : { reason: "Deactivated from the employee register." },
      );
      await load();
    } catch (caught) {
      setError(caught);
    }
  };

  return (
    <>
      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      <Notice tone="info" title="No salary is stored here">
        The employee register holds identity and employment metadata only. Salary exists
        solely as CKKS ciphertext on a payroll line, and the bank account number is sealed
        with AES-256-GCM, so only the last four digits are ever displayed.
      </Notice>

      <div className="card">
        <div className="spread">
          <h2>Employees</h2>
          <div className="row">
            <label htmlFor="employee-search" className="small muted" style={{ margin: 0 }}>
              Search
            </label>
            <input
              id="employee-search"
              style={{ width: 220 }}
              value={search}
              placeholder="Name, number or department"
              onChange={(event) => {
                setPage(1);
                setSearch(event.target.value);
              }}
            />
            {canWrite ? (
              <button type="button" onClick={() => setShowForm((open) => !open)}>
                {showForm ? "Close" : "Add employee"}
              </button>
            ) : null}
          </div>
        </div>

        {showForm && canWrite ? (
          <form onSubmit={create} style={{ marginTop: 16 }}>
            <div className="grid three">
              <div className="field">
                <label htmlFor="employee_no">Employee number</label>
                <input
                  id="employee_no"
                  required
                  value={form.employee_no}
                  onChange={(event) => setForm({ ...form, employee_no: event.target.value })}
                />
              </div>
              <div className="field">
                <label htmlFor="name">Full name</label>
                <input
                  id="name"
                  required
                  value={form.name}
                  onChange={(event) => setForm({ ...form, name: event.target.value })}
                />
              </div>
              <div className="field">
                <label htmlFor="ic_number">NRIC</label>
                <input
                  id="ic_number"
                  required
                  placeholder="900101-14-5566"
                  pattern="\d{6}-\d{2}-\d{4}"
                  value={form.ic_number}
                  onChange={(event) => setForm({ ...form, ic_number: event.target.value })}
                />
                <div className="hint">Six digits, dash, two digits, dash, four digits.</div>
              </div>
              <div className="field">
                <label htmlFor="department">Department</label>
                <input
                  id="department"
                  required
                  value={form.department}
                  onChange={(event) => setForm({ ...form, department: event.target.value })}
                />
              </div>
              <div className="field">
                <label htmlFor="position">Position</label>
                <input
                  id="position"
                  required
                  value={form.position}
                  onChange={(event) => setForm({ ...form, position: event.target.value })}
                />
              </div>
              <div className="field">
                <label htmlFor="email">Email</label>
                <input
                  id="email"
                  type="email"
                  value={form.email}
                  onChange={(event) => setForm({ ...form, email: event.target.value })}
                />
              </div>
              <div className="field">
                <label htmlFor="bank_name">Bank</label>
                <input
                  id="bank_name"
                  value={form.bank_name}
                  onChange={(event) => setForm({ ...form, bank_name: event.target.value })}
                />
              </div>
              <div className="field">
                <label htmlFor="bank_account_number">Account number</label>
                <input
                  id="bank_account_number"
                  value={form.bank_account_number}
                  onChange={(event) =>
                    setForm({ ...form, bank_account_number: event.target.value })
                  }
                />
                <div className="hint">Encrypted at rest; only the last four digits are shown.</div>
              </div>
              <div className="field">
                <label htmlFor="hrdf">HRD Corp levy applies</label>
                <select
                  id="hrdf"
                  value={form.hrdf_applicable ? "yes" : "no"}
                  onChange={(event) =>
                    setForm({ ...form, hrdf_applicable: event.target.value === "yes" })
                  }
                >
                  <option value="yes">Yes</option>
                  <option value="no">No</option>
                </select>
              </div>
            </div>
            <button type="submit" disabled={busy}>
              {busy ? <span className="spinner" aria-hidden /> : null} Create employee
            </button>
          </form>
        ) : null}
      </div>

      {loading ? (
        <Loading />
      ) : !listing || listing.items.length === 0 ? (
        <Empty>No employees match this filter.</Empty>
      ) : (
        <div className="card">
          <div className="table-wrap">
            <table>
              <caption className="small muted" style={{ captionSide: "bottom", textAlign: "left", paddingTop: 8 }}>
                {listing.total} employees. Salary is deliberately absent from this table.
              </caption>
              <thead>
                <tr>
                  <th scope="col">Number</th>
                  <th scope="col">Name</th>
                  <th scope="col">Department</th>
                  <th scope="col">Position</th>
                  <th scope="col">Bank</th>
                  <th scope="col">Status</th>
                  {canWrite ? <th scope="col">Action</th> : null}
                </tr>
              </thead>
              <tbody>
                {listing.items.map((employee) => (
                  <tr key={employee.id}>
                    <td className="mono">{employee.employee_no}</td>
                    <td>{employee.name}</td>
                    <td>{employee.department}</td>
                    <td>{employee.position}</td>
                    <td className="small">
                      {employee.bank_name ?? "-"}{" "}
                      <span className="muted">{employee.bank_account_masked ?? ""}</span>
                    </td>
                    <td>
                      <span className={`pill ${employee.active ? "" : "neutral"}`}>
                        {employee.active ? "Active" : "Deactivated"}
                      </span>
                    </td>
                    {canWrite ? (
                      <td>
                        <button
                          type="button"
                          className="secondary small"
                          onClick={() => void setActive(employee, !employee.active)}
                        >
                          {employee.active ? "Deactivate" : "Reactivate"}
                        </button>
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {listing.pages > 1 ? (
            <div className="row" style={{ marginTop: 12, justifyContent: "center" }}>
              <button
                type="button"
                className="secondary small"
                disabled={page <= 1}
                onClick={() => setPage((current) => current - 1)}
              >
                Previous
              </button>
              <span className="small muted">
                Page {listing.page} of {listing.pages}
              </span>
              <button
                type="button"
                className="secondary small"
                disabled={page >= listing.pages}
                onClick={() => setPage((current) => current + 1)}
              >
                Next
              </button>
            </div>
          ) : null}
        </div>
      )}
    </>
  );
}
