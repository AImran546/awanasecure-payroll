import { useCallback, useEffect, useState } from "react";

import { Empty, ErrorBanner, Loading, Notice, StatusPill } from "../components/common";
import { api } from "../lib/api";
import { downloadCsv, money, periodLabel, shortHash, timestamp } from "../lib/format";
import type { Batch } from "../lib/types";
import { useAuth } from "../state/AuthContext";

interface PaymentRow {
  batch_uid: string;
  payment_reference: string;
  aggregate_amount: string;
  status: string;
  submitted_at: string;
  settled_at?: string | null;
}

export default function ReportsPage() {
  const { hasRole } = useAuth();
  const canOpenDecrypted = hasRole("finance_approver");

  const [batches, setBatches] = useState<Batch[]>([]);
  const [payments, setPayments] = useState<PaymentRow[]>([]);
  const [statutory, setStatutory] = useState<Record<string, unknown> | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [status, paymentBody] = await Promise.all([
        api.get<{ batches?: Batch[]; items?: Batch[] }>("/api/v1/reports/batch-status"),
        api
          .get<{ payments?: PaymentRow[]; items?: PaymentRow[] }>("/api/v1/reports/payments")
          .catch(() => ({}) as { payments?: PaymentRow[]; items?: PaymentRow[] }),
      ]);
      setBatches(status.batches ?? status.items ?? []);
      setPayments(paymentBody.payments ?? paymentBody.items ?? []);
      setError(null);
    } catch (caught) {
      setError(caught);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const openStatutory = async (batchUid: string) => {
    setError(null);
    try {
      setStatutory(
        await api.get<Record<string, unknown>>(
          `/api/v1/reports/batches/${batchUid}/statutory`,
        ),
      );
    } catch (caught) {
      setError(caught);
    }
  };

  if (loading) return <Loading label="Loading reports" />;

  return (
    <>
      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      <Notice tone="info" title="Two kinds of report">
        The application server can only produce metadata: batch status, headcount,
        approval timestamps and payment references. Payslips, the payroll register and the
        statutory exports are produced inside the Finance Decryption Service after an
        authorised decryption, and are released once the bank confirms payment.
      </Notice>

      <div className="card">
        <div className="spread">
          <h2>Batch status summary</h2>
          <button
            type="button"
            className="secondary small"
            disabled={batches.length === 0}
            onClick={() =>
              downloadCsv(
                "batch-status.csv",
                batches.map((batch) => ({
                  batch_uid: batch.batch_uid,
                  period: periodLabel(batch.period_year, batch.period_month),
                  status: batch.status,
                  employees: batch.employee_count,
                  signed_control_total: batch.signed_control_total ?? "",
                  ciphertext_hash: batch.ciphertext_hash ?? "",
                })),
              )
            }
          >
            Download CSV
          </button>
        </div>

        {batches.length === 0 ? (
          <Empty>No batches yet.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Batch</th>
                  <th scope="col">Period</th>
                  <th scope="col">Status</th>
                  <th scope="col" className="num">Employees</th>
                  <th scope="col" className="num">Control total</th>
                  <th scope="col">Ciphertext hash</th>
                  {canOpenDecrypted ? <th scope="col" /> : null}
                </tr>
              </thead>
              <tbody>
                {batches.map((batch) => (
                  <tr key={batch.batch_uid}>
                    <td className="mono">{batch.batch_uid}</td>
                    <td>{periodLabel(batch.period_year, batch.period_month)}</td>
                    <td>
                      <StatusPill status={batch.status} />
                    </td>
                    <td className="num">{batch.employee_count}</td>
                    <td className="num">{money(batch.signed_control_total)}</td>
                    <td className="mono small">{shortHash(batch.ciphertext_hash, 10)}</td>
                    {canOpenDecrypted ? (
                      <td>
                        {batch.status === "paid" ? (
                          <button
                            type="button"
                            className="secondary small"
                            onClick={() => void openStatutory(batch.batch_uid)}
                          >
                            Statutory export
                          </button>
                        ) : (
                          <span className="small muted">Available once paid</span>
                        )}
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card">
        <h2>Payment references</h2>
        {payments.length === 0 ? (
          <Empty>No payment has been released yet.</Empty>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Batch</th>
                  <th scope="col">Reference</th>
                  <th scope="col" className="num">Amount</th>
                  <th scope="col">Status</th>
                  <th scope="col">Submitted</th>
                </tr>
              </thead>
              <tbody>
                {payments.map((row) => (
                  <tr key={row.payment_reference}>
                    <td className="mono">{row.batch_uid}</td>
                    <td className="mono">{row.payment_reference}</td>
                    <td className="num">{money(row.aggregate_amount)}</td>
                    <td>
                      <StatusPill status={row.status} />
                    </td>
                    <td className="small muted">{timestamp(row.submitted_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {statutory ? (
        <div className="card">
          <div className="spread">
            <h2>Statutory export</h2>
            <button
              type="button"
              className="secondary small"
              onClick={() => {
                const rows = (statutory.items ?? statutory.employees ?? []) as Array<
                  Record<string, unknown>
                >;
                if (Array.isArray(rows) && rows.length > 0) {
                  downloadCsv("statutory-export.csv", rows);
                }
              }}
            >
              Download CSV
            </button>
          </div>
          <p className="muted small">
            EPF, SOCSO, EIS and PCB per employee, produced inside the decryption boundary.
            PCB is a transparent estimate unless a manual figure was entered.
          </p>
          <pre className="mono" style={{ overflowX: "auto", maxHeight: 320 }}>
            {JSON.stringify(statutory, null, 2)}
          </pre>
        </div>
      ) : null}
    </>
  );
}
