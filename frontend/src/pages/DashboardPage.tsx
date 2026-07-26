import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { ErrorBanner, Lifecycle, Loading, StatusPill } from "../components/common";
import { api } from "../lib/api";
import { money, periodLabel, timestamp } from "../lib/format";
import type { Batch } from "../lib/types";
import { useAuth } from "../state/AuthContext";
import { useDraft } from "../state/DraftContext";

interface BatchListing {
  batches: Batch[];
}

export default function DashboardPage() {
  const { identity } = useAuth();
  const { draft } = useDraft();
  const [batches, setBatches] = useState<Batch[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const listing = await api.get<BatchListing>("/api/v1/payroll/batches", {
          limit: 25,
        });
        if (!cancelled) setBatches(listing.batches ?? []);
      } catch (caught) {
        if (!cancelled) setError(caught);
      } finally {
        if (!cancelled) setLoading(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const live = batches.filter((batch) => !["voided", "rejected"].includes(batch.status));
  const current = live[0] ?? null;
  const paid = batches.filter((batch) => batch.status === "paid").length;
  const awaiting = live.filter((batch) => batch.status.startsWith("pending")).length;

  return (
    <>
      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      <div className="card">
        <h1>Welcome, {identity?.user.full_name}</h1>
        <p className="muted">
          {identity?.user.role.description} Your role sees plaintext:{" "}
          <strong>{identity?.user.role.sees_plaintext}</strong>.
        </p>
      </div>

      <div className="grid four">
        <div className="card stat">
          <span className="label">Live batches</span>
          <span className="value">{live.length}</span>
        </div>
        <div className="card stat">
          <span className="label">Awaiting a decision</span>
          <span className="value">{awaiting}</span>
        </div>
        <div className="card stat">
          <span className="label">Paid</span>
          <span className="value">{paid}</span>
        </div>
        <div className="card stat">
          <span className="label">Draft in this browser</span>
          <span className="value">{draft.rows.length}</span>
        </div>
      </div>

      {current ? (
        <div className="card">
          <div className="spread">
            <div>
              <h2>
                {periodLabel(current.period_year, current.period_month)} &middot;{" "}
                <span className="mono">{current.batch_uid}</span>
              </h2>
              <p className="muted small">
                {current.employee_count} employees &middot; key{" "}
                <span className="mono">{current.key_version_uid}</span>
              </p>
            </div>
            <StatusPill status={current.status} />
          </div>
          <div style={{ marginTop: 14 }}>
            <Lifecycle status={current.status} />
          </div>
        </div>
      ) : null}

      <div className="card">
        <header className="spread">
          <h2>Recent payroll batches</h2>
          <Link to="/reports" className="small">
            Open reports
          </Link>
        </header>
        {loading ? (
          <Loading />
        ) : batches.length === 0 ? (
          <p className="muted">No payroll batch has been created yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Batch</th>
                  <th scope="col">Period</th>
                  <th scope="col">Status</th>
                  <th scope="col" className="num">
                    Employees
                  </th>
                  <th scope="col" className="num">
                    Signed control total
                  </th>
                  <th scope="col">Updated</th>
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
                    <td className="small muted">{timestamp(batch.updated_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
