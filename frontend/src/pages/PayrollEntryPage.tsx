import { useCallback, useEffect, useMemo, useState } from "react";

import { ErrorBanner, Lifecycle, Loading, Notice, StatusPill } from "../components/common";
import { api, unwrap } from "../lib/api";
import { money, periodLabel } from "../lib/format";
import {
  batchTotals,
  calculatePayroll,
  emptyInput,
  type PayrollInput,
} from "../lib/payroll";
import type { Batch } from "../lib/types";
import { useAuth } from "../state/AuthContext";
import { useDraft } from "../state/DraftContext";

interface PreparationEmployee {
  id: number;
  employee_no: string;
  name: string;
  department: string;
  hrdf_applicable: boolean;
  approved_inputs?: {
    overtime_hours_1_5?: number | string;
    overtime_hours_2_0?: number | string;
    overtime_hours_3_0?: number | string;
    claim_amount?: number | string;
    unpaid_leave_days?: number | string;
  };
}

interface Preparation {
  batch: Batch;
  employees: PreparationEmployee[];
  period: { year: number; month: number };
}

function numeric(value: unknown): number {
  const parsed = typeof value === "string" ? Number(value) : (value as number);
  return Number.isFinite(parsed) ? parsed : 0;
}

export default function PayrollEntryPage() {
  const { identity } = useAuth();
  const { draft, startBatch, updateRow, handOver, clear } = useDraft();

  const [batch, setBatch] = useState<Batch | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [period, setPeriod] = useState(() => {
    const now = new Date();
    return { year: now.getFullYear(), month: now.getMonth() + 1 };
  });

  const loadOpenBatch = useCallback(async () => {
    setLoading(true);
    try {
      const listing = await api.get<{ batches: Batch[] }>("/api/v1/payroll/batches", {
        limit: 25,
      });
      const open = (listing.batches ?? []).find((item) =>
        ["draft", "pending_hr_check"].includes(item.status),
      );
      setBatch(open ?? null);
      if (open) setPeriod({ year: open.period_year, month: open.period_month });
      setError(null);
    } catch (caught) {
      setError(caught);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadOpenBatch();
  }, [loadOpenBatch]);

  const createBatch = async () => {
    setBusy(true);
    setError(null);
    try {
      const created = unwrap<Batch>(
        await api.post("/api/v1/payroll/batches", {
          period_year: period.year,
          period_month: period.month,
        }),
        "batch",
      );
      setBatch(created);
      setNotice(`Created ${created.batch_uid}. Load the approved inputs to begin entry.`);
    } catch (caught) {
      setError(caught);
    } finally {
      setBusy(false);
    }
  };

  const loadPreparation = async () => {
    if (batch === null) return;
    setBusy(true);
    setError(null);
    try {
      const preparation = await api.get<Preparation>(
        `/api/v1/payroll/batches/${batch.batch_uid}/preparation`,
      );
      const rows: PayrollInput[] = preparation.employees.map((employee) => {
        const approved = employee.approved_inputs ?? {};
        return {
          ...emptyInput(employee),
          overtimeHours15: numeric(approved.overtime_hours_1_5),
          overtimeHours20: numeric(approved.overtime_hours_2_0),
          overtimeHours30: numeric(approved.overtime_hours_3_0),
          claim: numeric(approved.claim_amount),
          unpaidLeaveDays: numeric(approved.unpaid_leave_days),
        };
      });
      startBatch(batch.batch_uid, batch.period_year, batch.period_month, rows);
      setNotice(
        `Loaded ${rows.length} employees with their approved operational inputs. ` +
          "Salary figures you enter stay in this browser.",
      );
    } catch (caught) {
      setError(caught);
    } finally {
      setBusy(false);
    }
  };

  const calculations = useMemo(
    () => draft.rows.map((row) => calculatePayroll(row)),
    [draft.rows],
  );
  const totals = useMemo(() => batchTotals(calculations), [calculations]);

  const submitForCheck = async () => {
    if (batch === null || draft.rows.length === 0) return;
    setBusy(true);
    setError(null);
    try {
      // Only the employee identifiers cross the wire. The figures stay here
      // until the HR Checker encrypts them.
      await api.post(`/api/v1/payroll/batches/${batch.batch_uid}/submit-for-check`, {
        employee_ids: draft.rows.map((row) => row.employeeId),
      });
      handOver(identity?.user.username ?? "hr_maker");
      await loadOpenBatch();
      setNotice(
        "Submitted for checking. Hand this browser session to the HR Checker, who must " +
          "sign in as themselves before the draft can be encrypted.",
      );
    } catch (caught) {
      setError(caught);
    } finally {
      setBusy(false);
    }
  };

  if (loading) return <Loading label="Loading the current payroll batch" />;

  return (
    <>
      <ErrorBanner error={error} onDismiss={() => setError(null)} />
      {notice ? (
        <Notice tone="success" title="Status">
          {notice}
        </Notice>
      ) : null}

      <Notice tone="warn" title="You are inside the plaintext boundary">
        The figures on this screen exist only in this browser tab. They are never written
        to storage and never sent to the server; the HR Checker encrypts them with CKKS
        before anything leaves this machine.
      </Notice>

      {batch === null ? (
        <div className="card">
          <h2>Start a payroll batch</h2>
          <p className="muted">
            A batch can only be created once every attendance, leave, claim and overtime
            record for the period has been approved.
          </p>
          <div className="row">
            <div className="field" style={{ marginBottom: 0 }}>
              <label htmlFor="year">Year</label>
              <input
                id="year"
                type="number"
                min={2000}
                max={2999}
                value={period.year}
                onChange={(event) =>
                  setPeriod({ ...period, year: Number(event.target.value) })
                }
              />
            </div>
            <div className="field" style={{ marginBottom: 0 }}>
              <label htmlFor="month">Month</label>
              <input
                id="month"
                type="number"
                min={1}
                max={12}
                value={period.month}
                onChange={(event) =>
                  setPeriod({ ...period, month: Number(event.target.value) })
                }
              />
            </div>
            <button type="button" onClick={() => void createBatch()} disabled={busy}>
              Create batch
            </button>
          </div>
        </div>
      ) : (
        <div className="card">
          <div className="spread">
            <div>
              <h2>
                {periodLabel(batch.period_year, batch.period_month)} &middot;{" "}
                <span className="mono">{batch.batch_uid}</span>
              </h2>
              <p className="muted small">
                {batch.employee_count > 0
                  ? `${batch.employee_count} employees submitted`
                  : "No employees submitted yet"}
              </p>
            </div>
            <StatusPill status={batch.status} />
          </div>
          <div style={{ marginTop: 12 }}>
            <Lifecycle status={batch.status} />
          </div>
          {batch.status === "draft" ? (
            <div className="row" style={{ marginTop: 14 }}>
              <button type="button" onClick={() => void loadPreparation()} disabled={busy}>
                {busy ? <span className="spinner" aria-hidden /> : null} Load approved inputs
              </button>
              {draft.rows.length > 0 ? (
                <button type="button" className="secondary" onClick={() => clear("Draft discarded.")}>
                  Discard draft
                </button>
              ) : null}
            </div>
          ) : null}
        </div>
      )}

      {draft.rows.length > 0 ? (
        <div className="card">
          <div className="spread">
            <h2>Salary components</h2>
            <span className="small muted">Net pay recalculates as you type.</span>
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Employee</th>
                  <th scope="col" className="num">Basic</th>
                  <th scope="col" className="num">Allowance</th>
                  <th scope="col" className="num">Bonus</th>
                  <th scope="col" className="num">Claim</th>
                  <th scope="col" className="num">OT 1.5x h</th>
                  <th scope="col" className="num">Unpaid days</th>
                  <th scope="col">PCB</th>
                  <th scope="col" className="num">Zakat</th>
                  <th scope="col" className="num">EPF</th>
                  <th scope="col" className="num">SOCSO</th>
                  <th scope="col" className="num">EIS</th>
                  <th scope="col" className="num">Net pay</th>
                </tr>
              </thead>
              <tbody>
                {calculations.map((row) => (
                  <tr key={row.employeeId}>
                    <th scope="row" style={{ textTransform: "none", fontSize: 14 }}>
                      {row.employeeName}
                      <div className="small muted mono">{row.employeeNo}</div>
                    </th>
                    {(
                      [
                        ["basic", row.basic],
                        ["allowance", row.allowance],
                        ["bonus", row.bonus],
                        ["claim", row.claim],
                        ["overtimeHours15", row.overtimeHours15],
                        ["unpaidLeaveDays", row.unpaidLeaveDays],
                      ] as Array<[keyof PayrollInput, number]>
                    ).map(([field, value]) => (
                      <td key={String(field)} className="num">
                        <label className="small muted" style={{ display: "none" }} htmlFor={`${String(field)}-${row.employeeId}`}>
                          {String(field)} for {row.employeeName}
                        </label>
                        <input
                          id={`${String(field)}-${row.employeeId}`}
                          className="cell"
                          type="number"
                          min={0}
                          step="0.01"
                          value={value}
                          aria-label={`${String(field)} for ${row.employeeName}`}
                          onChange={(event) =>
                            updateRow(row.employeeId, {
                              [field]: Number(event.target.value) || 0,
                            } as Partial<PayrollInput>)
                          }
                        />
                      </td>
                    ))}
                    <td>
                      <select
                        className="cell"
                        aria-label={`PCB mode for ${row.employeeName}`}
                        value={row.pcbMode}
                        onChange={(event) =>
                          updateRow(row.employeeId, {
                            pcbMode: event.target.value as "estimate" | "manual",
                          })
                        }
                      >
                        <option value="estimate">Estimate</option>
                        <option value="manual">Manual</option>
                      </select>
                      {row.pcbMode === "manual" ? (
                        <input
                          className="cell"
                          type="number"
                          min={0}
                          step="0.01"
                          style={{ marginTop: 4 }}
                          aria-label={`Manual PCB for ${row.employeeName}`}
                          value={row.manualPcb}
                          onChange={(event) =>
                            updateRow(row.employeeId, {
                              manualPcb: Number(event.target.value) || 0,
                            })
                          }
                        />
                      ) : (
                        <div className="small muted num">{money(row.pcb)}</div>
                      )}
                    </td>
                    <td className="num">
                      <input
                        className="cell"
                        type="number"
                        min={0}
                        step="0.01"
                        aria-label={`Zakat for ${row.employeeName}`}
                        value={row.zakat}
                        onChange={(event) =>
                          updateRow(row.employeeId, { zakat: Number(event.target.value) || 0 })
                        }
                      />
                    </td>
                    <td className="num small muted">{money(row.employeeEpf)}</td>
                    <td className="num small muted">{money(row.employeeSocso)}</td>
                    <td className="num small muted">{money(row.employeeEis)}</td>
                    <td className="num">
                      <strong>{money(row.netPay)}</strong>
                    </td>
                  </tr>
                ))}
              </tbody>
              <tfoot>
                <tr>
                  <td colSpan={12}>Batch control total ({calculations.length} employees)</td>
                  <td className="num">{money(totals.netPay)}</td>
                </tr>
              </tfoot>
            </table>
          </div>

          <div className="grid four" style={{ marginTop: 14 }}>
            <div className="stat">
              <span className="label">Gross pay</span>
              <span className="value">{money(totals.grossPay)}</span>
            </div>
            <div className="stat">
              <span className="label">Employee deductions</span>
              <span className="value">{money(totals.employeeDeductions)}</span>
            </div>
            <div className="stat">
              <span className="label">Employer contributions</span>
              <span className="value">{money(totals.employerContributions)}</span>
            </div>
            <div className="stat">
              <span className="label">Employer cost</span>
              <span className="value">{money(totals.employerCost)}</span>
            </div>
          </div>

          {batch?.status === "draft" ? (
            <div className="row" style={{ marginTop: 16 }}>
              <button type="button" onClick={() => void submitForCheck()} disabled={busy}>
                {busy ? <span className="spinner" aria-hidden /> : null} Submit for checking
              </button>
              <span className="small muted">
                Sends the employee list only. The figures stay in this browser for the
                Checker to verify and encrypt.
              </span>
            </div>
          ) : null}
        </div>
      ) : batch !== null && batch.status === "pending_hr_check" ? (
        <Notice tone="info" title="Waiting for the HR Checker">
          The draft has been handed over. The Checker must sign in as a different user in
          this browser session, verify the figures against the source documents, and then
          encrypt and sign.
        </Notice>
      ) : null}
    </>
  );
}
