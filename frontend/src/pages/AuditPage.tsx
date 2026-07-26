import { useCallback, useEffect, useState } from "react";

import { Empty, ErrorBanner, Loading, Notice } from "../components/common";
import { api } from "../lib/api";
import { humaniseAction, shortHash, timestamp } from "../lib/format";
import type { AuditEntry } from "../lib/types";
import { useAuth } from "../state/AuthContext";

interface Verification {
  valid: boolean;
  checked: number;
  total?: number;
  head_hash?: string;
  broken_at_seq?: number;
  reason?: string;
}

export default function AuditPage() {
  const { hasRole } = useAuth();
  const isAdmin = hasRole("system_administrator");

  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [verification, setVerification] = useState<Verification | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [filter, setFilter] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const body = await api.get<{ entries?: AuditEntry[]; items?: AuditEntry[] }>(
        isAdmin ? "/api/v1/admin/audit" : "/api/v1/admin/audit",
        { limit: 100, action: filter || undefined },
      );
      setEntries(body.entries ?? body.items ?? []);
      setError(null);
    } catch (caught) {
      setError(caught);
    } finally {
      setLoading(false);
    }
  }, [filter, isAdmin]);

  useEffect(() => {
    void load();
  }, [load]);

  const verify = async () => {
    setError(null);
    try {
      setVerification(await api.get<Verification>("/api/v1/admin/audit/verify"));
    } catch (caught) {
      setError(caught);
    }
  };

  return (
    <>
      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      <Notice tone="info" title="Append-only and hash-chained">
        Each entry commits to the hash of the one before it, so editing or removing any row
        breaks every hash that follows. PostgreSQL triggers reject UPDATE and DELETE on this
        table outright, which is why the chain check is meaningful rather than decorative.
      </Notice>

      {!isAdmin ? (
        <Notice tone="warn" title="Restricted">
          The full audit journal is available to the System Administrator. Your role can see
          the timeline of a batch you are involved in from that batch&rsquo;s screen.
        </Notice>
      ) : null}

      <div className="card">
        <div className="spread">
          <h2>Audit trail</h2>
          <div className="row">
            <label htmlFor="audit-filter" className="small muted" style={{ margin: 0 }}>
              Action
            </label>
            <input
              id="audit-filter"
              style={{ width: 220 }}
              value={filter}
              placeholder="e.g. batch.verify_and_sign"
              onChange={(event) => setFilter(event.target.value)}
            />
            {isAdmin ? (
              <button type="button" onClick={() => void verify()}>
                Verify chain
              </button>
            ) : null}
          </div>
        </div>

        {verification ? (
          <Notice
            tone={verification.valid ? "success" : "danger"}
            title={verification.valid ? "Chain intact" : "Chain broken"}
          >
            {verification.valid
              ? `${verification.checked} entries recomputed and matched. Head hash ${shortHash(
                  verification.head_hash,
                  16,
                )}.`
              : `Broken at sequence ${verification.broken_at_seq}: ${verification.reason}`}
          </Notice>
        ) : null}
      </div>

      {loading ? (
        <Loading />
      ) : entries.length === 0 ? (
        <Empty>No audit entries match this filter.</Empty>
      ) : (
        <div className="card">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col" className="num">Seq</th>
                  <th scope="col">When</th>
                  <th scope="col">Actor</th>
                  <th scope="col">Action</th>
                  <th scope="col">Outcome</th>
                  <th scope="col">Entity</th>
                  <th scope="col">Entry hash</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((entry) => (
                  <tr key={entry.seq}>
                    <td className="num mono">{entry.seq}</td>
                    <td className="small">{timestamp(entry.created_at)}</td>
                    <td className="small">
                      {entry.actor_username ?? "system"}
                      <div className="muted">{entry.actor_role ?? ""}</div>
                    </td>
                    <td>{humaniseAction(entry.action)}</td>
                    <td>
                      <span className={`pill ${entry.outcome === "success" ? "" : "danger"}`}>
                        {entry.outcome}
                      </span>
                    </td>
                    <td className="small mono">
                      {entry.entity_type ?? "-"}
                      {entry.entity_id ? ` #${entry.entity_id}` : ""}
                    </td>
                    <td className="mono small">{shortHash(entry.entry_hash, 8)}</td>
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
