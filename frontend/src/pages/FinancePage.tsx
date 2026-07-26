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
import { api, unwrap } from "../lib/api";
import { money, periodLabel, shortHash, timestamp } from "../lib/format";
import type { Batch } from "../lib/types";
import { useAuth } from "../state/AuthContext";

interface Review {
  batch_uid: string;
  period_year: number;
  period_month: number;
  status: string;
  employee_count: number;
  budget_amount: string | null;
  signed_control_total: string | null;
  ciphertext_hash: string | null;
  key_version_uid: string;
  signature: {
    stage?: string;
    signature_valid?: boolean;
    hash_matches?: boolean;
    signer?: Record<string, unknown> | null;
    verified_at?: string;
  };
  documents: Array<Record<string, unknown>>;
  actors: Record<string, { full_name: string; username: string } | null>;
  timestamps: Record<string, string | null>;
}

export default function FinancePage() {
  const { hasRole } = useAuth();
  const [queue, setQueue] = useState<Batch[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [review, setReview] = useState<Review | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [comment, setComment] = useState("");
  const [dialogOpen, setDialogOpen] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const loadQueue = useCallback(async () => {
    setLoading(true);
    try {
      const body = await api.get<{ batches?: Batch[]; items?: Batch[] }>(
        "/api/v1/finance/queue",
      );
      const batches = body.batches ?? body.items ?? [];
      setQueue(batches);
      setSelected((current) => current ?? batches[0]?.batch_uid ?? null);
      setError(null);
    } catch (caught) {
      setError(caught);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadQueue();
  }, [loadQueue]);

  useEffect(() => {
    if (selected === null) {
      setReview(null);
      return;
    }
    let cancelled = false;
    void (async () => {
      try {
        const body = await api.get(`/api/v1/finance/batches/${selected}/review`);
        if (!cancelled) setReview(unwrap<Review>(body, "review", "batch"));
      } catch (caught) {
        if (!cancelled) setError(caught);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [selected, notice]);

  const decide = async (endpoint: string, decision: "approve" | "reject") => {
    if (selected === null) return;
    if (decision === "reject" && !comment.trim()) {
      setError(new Error("A rejection must record why the batch was refused."));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.post(`/api/v1/finance/batches/${selected}/${endpoint}`, {
        decision,
        comment: comment || "Reviewed against the signed control total and budget.",
      });
      setComment("");
      setNotice(`Recorded: ${decision}.`);
      await loadQueue();
    } catch (caught) {
      setError(caught);
    } finally {
      setBusy(false);
    }
  };

  const authorise = async ({ nonce }: { nonce: string }) => {
    if (selected === null) return;
    await api.post(`/api/v1/finance/batches/${selected}/approver-authorise`, {
      step_up_nonce: nonce,
      comment: comment || "Authorised for controlled internal decryption.",
    });
    setDialogOpen(false);
    setNotice("Authorised. Open the decryption and release screen to continue.");
    await loadQueue();
  };

  if (loading) return <Loading label="Loading the Finance queue" />;

  return (
    <>
      <ErrorBanner error={error} onDismiss={() => setError(null)} />
      {notice ? (
        <Notice tone="success" title="Recorded">
          {notice}
        </Notice>
      ) : null}

      <Notice tone="info" title="Aggregate evidence only">
        Finance reviews the signed control total, the budget, the employee count, the
        ciphertext hash and the signature status. No screen in this section can display an
        individual salary, and the API refuses to return one to a Finance role.
      </Notice>

      {queue.length === 0 ? (
        <Empty>No batch is currently waiting for a Finance decision.</Empty>
      ) : (
        <div className="card">
          <h2>Awaiting Finance</h2>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Batch</th>
                  <th scope="col">Period</th>
                  <th scope="col">Status</th>
                  <th scope="col" className="num">Employees</th>
                  <th scope="col" className="num">Control total</th>
                  <th scope="col" />
                </tr>
              </thead>
              <tbody>
                {queue.map((batch) => (
                  <tr key={batch.batch_uid}>
                    <td className="mono">{batch.batch_uid}</td>
                    <td>{periodLabel(batch.period_year, batch.period_month)}</td>
                    <td>
                      <StatusPill status={batch.status} />
                    </td>
                    <td className="num">{batch.employee_count}</td>
                    <td className="num">{money(batch.signed_control_total)}</td>
                    <td>
                      <button
                        type="button"
                        className="secondary small"
                        onClick={() => setSelected(batch.batch_uid)}
                      >
                        Review
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {review ? (
        <div className="card">
          <div className="spread">
            <div>
              <h2>
                {periodLabel(review.period_year, review.period_month)} &middot;{" "}
                <span className="mono">{review.batch_uid}</span>
              </h2>
              <p className="muted small">
                Prepared by {review.actors?.hr_maker?.full_name ?? "-"}, signed by{" "}
                {review.actors?.hr_checker?.full_name ?? "-"}
              </p>
            </div>
            <StatusPill status={review.status} />
          </div>

          <div style={{ margin: "12px 0" }}>
            <Lifecycle status={review.status} />
          </div>

          <div className="grid three">
            <div className="stat">
              <span className="label">Signed control total</span>
              <span className="value">{money(review.signed_control_total)}</span>
            </div>
            <div className="stat">
              <span className="label">Budget</span>
              <span className="value">{money(review.budget_amount)}</span>
            </div>
            <div className="stat">
              <span className="label">Employees</span>
              <span className="value">{review.employee_count}</span>
            </div>
          </div>

          <dl className="evidence grid two" style={{ marginTop: 14 }}>
            <div>
              <dt>Ciphertext hash</dt>
              <dd className="mono">{shortHash(review.ciphertext_hash, 24)}</dd>
            </div>
            <div>
              <dt>Key version</dt>
              <dd className="mono">{review.key_version_uid}</dd>
            </div>
            <div>
              <dt>Signature</dt>
              <dd>
                {review.signature?.signature_valid ? (
                  <span className="pill">Valid</span>
                ) : (
                  <span className="pill danger">Not verified</span>
                )}{" "}
                {review.signature?.hash_matches ? (
                  <span className="pill">Hash matches stored ciphertext</span>
                ) : (
                  <span className="pill danger">Hash mismatch</span>
                )}
              </dd>
            </div>
            <div>
              <dt>Supporting documents</dt>
              <dd>{review.documents?.length ?? 0} recorded</dd>
            </div>
            <div>
              <dt>Signed at</dt>
              <dd>{timestamp(review.timestamps?.signed_at)}</dd>
            </div>
            <div>
              <dt>Computed at</dt>
              <dd>{timestamp(review.timestamps?.computed_at)}</dd>
            </div>
          </dl>

          <div className="field" style={{ marginTop: 8 }}>
            <label htmlFor="finance-comment">Comment</label>
            <input
              id="finance-comment"
              value={comment}
              placeholder="Required when rejecting"
              onChange={(event) => setComment(event.target.value)}
            />
          </div>

          <div className="row">
            {hasRole("finance_maker") && review.status === "pending_finance_maker" ? (
              <>
                <button type="button" disabled={busy} onClick={() => void decide("maker-review", "approve")}>
                  Approve as Finance Maker
                </button>
                <button
                  type="button"
                  className="danger"
                  disabled={busy}
                  onClick={() => void decide("maker-review", "reject")}
                >
                  Reject
                </button>
              </>
            ) : null}

            {hasRole("finance_checker") && review.status === "pending_finance_checker" ? (
              <>
                <button type="button" disabled={busy} onClick={() => void decide("checker-approve", "approve")}>
                  Approve as Finance Checker
                </button>
                <button
                  type="button"
                  className="danger"
                  disabled={busy}
                  onClick={() => void decide("checker-approve", "reject")}
                >
                  Reject
                </button>
              </>
            ) : null}

            {hasRole("finance_approver") && review.status === "pending_finance_approver" ? (
              <button type="button" disabled={busy} onClick={() => setDialogOpen(true)}>
                Authorise controlled decryption
              </button>
            ) : null}
          </div>
        </div>
      ) : null}

      <StepUpDialog
        open={dialogOpen}
        action="batch.finance_approver_authorise"
        batchUid={selected ?? undefined}
        title="Authorise controlled decryption"
        description="This permits the Finance Decryption Service to use the CKKS secret key for this batch, once."
        confirmLabel="Authorise"
        confirmations={[
          "I have reviewed the signed control total against the approved budget.",
          "I confirm the Finance Maker and Finance Checker approvals were made by different people.",
        ]}
        onCancel={() => setDialogOpen(false)}
        onConfirm={authorise}
      />
    </>
  );
}
