import { useCallback, useEffect, useState } from "react";

import {
  Empty,
  ErrorBanner,
  Lifecycle,
  Loading,
  Notice,
  StatusPill,
  StepUpDialog,
} from "../components/common";
import { api } from "../lib/api";
import { downloadCsv, money, periodLabel, shortHash, timestamp } from "../lib/format";
import type { Batch } from "../lib/types";

interface Reconciliation {
  matched?: boolean;
  difference?: string;
  tolerance?: string;
  duration_ms?: number;
  key_version_uid?: string;
  employee_count?: number;
}

interface Payslip {
  employee_id: number;
  employee_no: string;
  employee_name: string;
  department?: string;
  earnings: Record<string, string>;
  employee_deductions: Record<string, string>;
  employer_contributions: Record<string, string>;
  totals: Record<string, string>;
  bank?: { name?: string; account_masked?: string };
}

/**
 * The decryption boundary.
 *
 * Nothing on this page decrypts anything. It asks the Finance Decryption
 * Service to do so, having first proved the batch was approved, and then shows
 * the reconciliation verdict. The plaintext payslips it renders afterwards come
 * from that service, not from the application database.
 */
export default function BankPortalPage() {
  const [batches, setBatches] = useState<Batch[]>([]);
  const [selected, setSelected] = useState<Batch | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [dialog, setDialog] = useState<"decrypt" | null>(null);
  const [reconciliation, setReconciliation] = useState<Reconciliation | null>(null);
  const [payment, setPayment] = useState<Record<string, unknown> | null>(null);
  const [payslips, setPayslips] = useState<Payslip[]>([]);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const listing = await api.get<{ batches: Batch[] }>("/api/v1/payroll/batches", {
        limit: 50,
      });
      const relevant = (listing.batches ?? []).filter((batch) =>
        ["approved_for_release", "decrypted", "paid"].includes(batch.status),
      );
      setBatches(relevant);
      setSelected((current) => {
        const refreshed = relevant.find((batch) => batch.batch_uid === current?.batch_uid);
        return refreshed ?? relevant[0] ?? null;
      });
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

  const decrypt = async ({ nonce }: { nonce: string }) => {
    if (selected === null) return;
    setBusy(true);
    setError(null);
    try {
      const response = await api.post<{ reconciliation: Reconciliation }>(
        `/api/v1/finance/batches/${selected.batch_uid}/decrypt`,
        { step_up_nonce: nonce },
      );
      setReconciliation(response.reconciliation ?? null);
      setDialog(null);
      await load();
    } catch (caught) {
      setError(caught);
      setDialog(null);
      await load();
    } finally {
      setBusy(false);
    }
  };

  const release = async () => {
    if (selected === null) return;
    setBusy(true);
    setError(null);
    try {
      const response = await api.post<Record<string, unknown>>(
        `/api/v1/finance/batches/${selected.batch_uid}/release`,
        {},
      );
      setPayment((response.payment as Record<string, unknown>) ?? response);
      await load();
    } catch (caught) {
      setError(caught);
    } finally {
      setBusy(false);
    }
  };

  const openPayslips = async () => {
    if (selected === null) return;
    setBusy(true);
    setError(null);
    try {
      const body = await api.get<{ payslips: { payslips?: Payslip[] } | Payslip[] }>(
        `/api/v1/reports/batches/${selected.batch_uid}/payslips`,
      );
      const inner = body.payslips;
      setPayslips(Array.isArray(inner) ? inner : (inner?.payslips ?? []));
    } catch (caught) {
      setError(caught);
    } finally {
      setBusy(false);
    }
  };

  if (loading) return <Loading label="Loading approved batches" />;

  return (
    <>
      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      <Notice tone="info" title="This is the only place a salary can be decrypted">
        The CKKS secret key lives inside the Finance Decryption Service and never leaves
        it. Authorising a decryption here lets that service use the key once, for one
        batch, after it independently re-verifies the ciphertext hash and the HR
        Checker&rsquo;s signature.
      </Notice>

      {batches.length === 0 ? (
        <Empty>No batch has been authorised for decryption.</Empty>
      ) : (
        <div className="card">
          <h2>Approved batches</h2>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Batch</th>
                  <th scope="col">Period</th>
                  <th scope="col">Status</th>
                  <th scope="col" className="num">Control total</th>
                  <th scope="col" />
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
                    <td className="num">{money(batch.signed_control_total)}</td>
                    <td>
                      <button
                        type="button"
                        className="secondary small"
                        onClick={() => {
                          setSelected(batch);
                          setReconciliation(null);
                          setPayment(null);
                          setPayslips([]);
                        }}
                      >
                        Open
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {selected ? (
        <div className="card">
          <div className="spread">
            <div>
              <h2>
                {periodLabel(selected.period_year, selected.period_month)} &middot;{" "}
                <span className="mono">{selected.batch_uid}</span>
              </h2>
              <p className="muted small">
                Ciphertext hash <span className="mono">{shortHash(selected.ciphertext_hash, 18)}</span>
              </p>
            </div>
            <StatusPill status={selected.status} />
          </div>

          <div style={{ margin: "12px 0" }}>
            <Lifecycle status={selected.status} />
          </div>

          <div className="row">
            {selected.status === "approved_for_release" ? (
              <button type="button" onClick={() => setDialog("decrypt")} disabled={busy}>
                Decrypt and reconcile
              </button>
            ) : null}
            {selected.status === "decrypted" ? (
              <button type="button" onClick={() => void release()} disabled={busy}>
                {busy ? <span className="spinner" aria-hidden /> : null} Release payment
              </button>
            ) : null}
            {selected.status === "paid" ? (
              <button type="button" className="secondary" onClick={() => void openPayslips()} disabled={busy}>
                Open payslips
              </button>
            ) : null}
          </div>

          {reconciliation ? (
            <div style={{ marginTop: 16 }}>
              <Notice
                tone={reconciliation.matched ? "success" : "danger"}
                title={
                  reconciliation.matched
                    ? "Reconciled with the signed control total"
                    : "Reconciliation failed"
                }
              >
                Difference {reconciliation.difference ?? "-"} against a tolerance of{" "}
                {reconciliation.tolerance ?? "-"}, over {reconciliation.employee_count ?? "?"}{" "}
                employees, in {Math.round(reconciliation.duration_ms ?? 0)} ms.
              </Notice>
            </div>
          ) : null}

          {payment ? (
            <div className="card" style={{ marginTop: 16, background: "#fbfdfc" }}>
              <h3>Payment released</h3>
              <dl className="evidence grid three">
                <div>
                  <dt>Bank reference</dt>
                  <dd className="mono">
                    {String(payment.payment_reference ?? payment.reference ?? "-")}
                  </dd>
                </div>
                <div>
                  <dt>Status</dt>
                  <dd>{String(payment.status ?? "-")}</dd>
                </div>
                <div>
                  <dt>Released at</dt>
                  <dd>{timestamp(String(payment.released_at ?? payment.submitted_at ?? ""))}</dd>
                </div>
              </dl>
              <p className="small muted">
                The reference is issued by the external bank and is immutable. Repeating the
                release returns the same reference rather than paying twice.
              </p>
            </div>
          ) : null}

          {payslips.length > 0 ? (
            <div style={{ marginTop: 16 }}>
              <div className="spread">
                <h3>Payslips ({payslips.length})</h3>
                <button
                  type="button"
                  className="secondary small"
                  onClick={() =>
                    downloadCsv(
                      `payroll-register-${selected.batch_uid}.csv`,
                      payslips.map((slip) => ({
                        employee_no: slip.employee_no,
                        employee_name: slip.employee_name,
                        department: slip.department ?? "",
                        ...slip.earnings,
                        ...slip.employee_deductions,
                        ...slip.employer_contributions,
                        ...slip.totals,
                      })),
                    )
                  }
                >
                  Download register (CSV)
                </button>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Employee</th>
                      <th scope="col" className="num">Gross</th>
                      <th scope="col" className="num">Deductions</th>
                      <th scope="col" className="num">Net pay</th>
                      <th scope="col">Account</th>
                    </tr>
                  </thead>
                  <tbody>
                    {payslips.map((slip) => (
                      <tr key={slip.employee_id}>
                        <th scope="row" style={{ textTransform: "none", fontSize: 14 }}>
                          {slip.employee_name}
                          <div className="small muted mono">{slip.employee_no}</div>
                        </th>
                        <td className="num">{money(slip.totals.gross_pay)}</td>
                        <td className="num">{money(slip.totals.total_deductions)}</td>
                        <td className="num">
                          <strong>{money(slip.totals.net_pay)}</strong>
                        </td>
                        <td className="small muted">{slip.bank?.account_masked ?? "-"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ) : null}
        </div>
      ) : null}

      <StepUpDialog
        open={dialog === "decrypt"}
        action="batch.decrypt_inside_boundary"
        batchUid={selected?.batch_uid}
        title="Decrypt inside the Finance boundary"
        description="The decryption service re-verifies the signature and ciphertext hash before it unseals the key. A mismatch rejects the batch and no payment is made."
        confirmLabel="Decrypt and reconcile"
        confirmations={[
          "I authorise a single controlled decryption of this batch.",
        ]}
        onCancel={() => setDialog(null)}
        onConfirm={decrypt}
      />
    </>
  );
}
