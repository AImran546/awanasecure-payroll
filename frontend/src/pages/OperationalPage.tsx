import { useCallback, useEffect, useState } from "react";

import { Empty, ErrorBanner, Loading, Notice } from "../components/common";
import { api } from "../lib/api";
import { humaniseStatus, money, timestamp } from "../lib/format";
import type { OperationalRecord, Readiness } from "../lib/types";
import { useAuth } from "../state/AuthContext";

const KINDS = [
  { key: "attendance", label: "Attendance" },
  { key: "leave", label: "Leave" },
  { key: "claims", label: "Claims" },
  { key: "overtime", label: "Overtime" },
] as const;

type Kind = (typeof KINDS)[number]["key"];

function describe(record: OperationalRecord): string {
  switch (record.kind) {
    case "attendance":
      return `${record.days_present ?? "-"} days present, ${record.days_absent ?? "-"} absent`;
    case "leave":
      return `${record.leave_type ?? "Leave"} — ${record.days ?? "?"} day(s)${
        record.unpaid ? ", unpaid" : ""
      }`;
    case "claims":
      return `${record.claim_type ?? "Claim"} — ${money(record.amount as string)}`;
    case "overtime":
      return `${record.hours ?? "?"} h at ${record.multiplier ?? "?"}x`;
    default:
      return "-";
  }
}

export default function OperationalPage() {
  const { hasRole } = useAuth();
  const canSubmit = hasRole("hr_maker");
  const canDecide = hasRole("hr_manager");

  const now = new Date();
  const [period, setPeriod] = useState({
    year: now.getFullYear(),
    month: now.getMonth() + 1,
  });
  const [kind, setKind] = useState<Kind>("attendance");
  const [records, setRecords] = useState<OperationalRecord[]>([]);
  const [readiness, setReadiness] = useState<Readiness | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [comment, setComment] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [listing, ready] = await Promise.all([
        api.get<{ items: OperationalRecord[] }>(`/api/v1/operational/${kind}`, {
          year: period.year,
          month: period.month,
          limit: 200,
        }),
        api.get<Readiness>("/api/v1/operational/readiness", {
          year: period.year,
          month: period.month,
        }),
      ]);
      setRecords(listing.items ?? []);
      setReadiness(ready);
      setError(null);
    } catch (caught) {
      setError(caught);
    } finally {
      setLoading(false);
    }
  }, [kind, period]);

  useEffect(() => {
    void load();
  }, [load]);

  const act = async (record: OperationalRecord, action: "submit" | "approve" | "reject") => {
    setError(null);
    try {
      const body =
        action === "submit"
          ? {}
          : { manager_comment: comment || (action === "approve" ? "Approved." : "") };
      if (action === "reject" && !comment.trim()) {
        setError(new Error("A rejection must tell the HR Maker what to correct."));
        return;
      }
      await api.post(`/api/v1/operational/${record.kind}/${record.id}/${action}`, body);
      setComment("");
      await load();
    } catch (caught) {
      setError(caught);
    }
  };

  return (
    <>
      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      <div className="card">
        <div className="spread">
          <div>
            <h2>Operational inputs</h2>
            <p className="muted small">
              Attendance, leave, claims and overtime. Payroll cannot start until every
              record for the period has been approved or rejected.
            </p>
          </div>
          <div className="row">
            <label htmlFor="op-year" className="small muted" style={{ margin: 0 }}>
              Period
            </label>
            <input
              id="op-year"
              type="number"
              style={{ width: 90 }}
              value={period.year}
              onChange={(event) => setPeriod({ ...period, year: Number(event.target.value) })}
            />
            <input
              aria-label="Month"
              type="number"
              min={1}
              max={12}
              style={{ width: 70 }}
              value={period.month}
              onChange={(event) => setPeriod({ ...period, month: Number(event.target.value) })}
            />
          </div>
        </div>

        {readiness ? (
          <Notice tone={readiness.ready ? "success" : "warn"} title={readiness.ready ? "Ready for payroll" : "Not ready for payroll"}>
            {readiness.ready
              ? "Every operational record for this period has been decided."
              : readiness.blocking
                  .map((item) => `${item.count} ${item.kind} still ${item.status}`)
                  .join("; ")}
          </Notice>
        ) : null}

        <div className="row" style={{ marginTop: 12 }} role="tablist" aria-label="Record type">
          {KINDS.map((item) => (
            <button
              key={item.key}
              type="button"
              role="tab"
              aria-selected={kind === item.key}
              className={kind === item.key ? "" : "secondary"}
              onClick={() => setKind(item.key)}
            >
              {item.label}
              {readiness ? (
                <span className="small" style={{ opacity: 0.75 }}>
                  {" "}
                  ({Object.values(readiness.counts[item.key] ?? {}).reduce((a, b) => a + b, 0)})
                </span>
              ) : null}
            </button>
          ))}
        </div>
      </div>

      {canDecide ? (
        <div className="card">
          <div className="field" style={{ marginBottom: 0 }}>
            <label htmlFor="manager-comment">Manager comment</label>
            <input
              id="manager-comment"
              value={comment}
              placeholder="Required when rejecting"
              onChange={(event) => setComment(event.target.value)}
            />
          </div>
        </div>
      ) : null}

      {loading ? (
        <Loading />
      ) : records.length === 0 ? (
        <Empty>No {kind} records for this period.</Empty>
      ) : (
        <div className="card">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Employee</th>
                  <th scope="col">Detail</th>
                  <th scope="col">Status</th>
                  <th scope="col">Decided</th>
                  <th scope="col">Comment</th>
                  {canSubmit || canDecide ? <th scope="col">Action</th> : null}
                </tr>
              </thead>
              <tbody>
                {records.map((record) => (
                  <tr key={`${record.kind}-${record.id}`}>
                    <th scope="row" style={{ textTransform: "none", fontSize: 14 }}>
                      {record.employee_name ?? `#${record.employee_id}`}
                      <div className="small muted mono">{record.employee_no ?? ""}</div>
                    </th>
                    <td>{describe(record)}</td>
                    <td>
                      <span
                        className={`pill ${
                          record.status === "approved"
                            ? ""
                            : record.status === "rejected"
                              ? "danger"
                              : record.status === "draft"
                                ? "neutral"
                                : "warn"
                        }`}
                      >
                        {humaniseStatus(record.status)}
                      </span>
                    </td>
                    <td className="small muted">{timestamp(record.decided_at)}</td>
                    <td className="small">{record.manager_comment ?? "-"}</td>
                    {canSubmit || canDecide ? (
                      <td>
                        <div className="row">
                          {canSubmit && ["draft", "rejected"].includes(record.status) ? (
                            <button
                              type="button"
                              className="small"
                              onClick={() => void act(record, "submit")}
                            >
                              Submit
                            </button>
                          ) : null}
                          {canDecide && record.status === "submitted" ? (
                            <>
                              <button
                                type="button"
                                className="small"
                                onClick={() => void act(record, "approve")}
                              >
                                Approve
                              </button>
                              <button
                                type="button"
                                className="small danger"
                                onClick={() => void act(record, "reject")}
                              >
                                Reject
                              </button>
                            </>
                          ) : null}
                        </div>
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </>
  );
}
