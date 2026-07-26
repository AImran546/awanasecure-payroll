import { useCallback, useEffect, useState } from "react";

import { Empty, ErrorBanner, Loading, Notice } from "../components/common";
import { api } from "../lib/api";
import { shortHash, timestamp } from "../lib/format";

interface KeyVersion {
  key_version_uid: string;
  status: string;
  context_fingerprint: string;
  public_key_fingerprint: string;
  packing_version: string;
  created_at: string;
  retired_at: string | null;
  notes?: string | null;
}

export default function AdminKeysPage() {
  const [versions, setVersions] = useState<KeyVersion[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const body = await api.get<{ key_versions?: KeyVersion[]; items?: KeyVersion[] }>(
        "/api/v1/admin/key-versions",
      );
      setVersions(body.key_versions ?? body.items ?? []);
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

  const rotate = async () => {
    if (!reason.trim()) {
      setError(new Error("Record why the key is being rotated."));
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.post("/api/v1/admin/key-versions/rotate", { reason });
      setReason("");
      setNotice(
        "Rotated. New batches use the new key; existing batches keep pointing at the " +
          "version they were encrypted under, so they remain decryptable.",
      );
      await load();
    } catch (caught) {
      setError(caught);
    } finally {
      setBusy(false);
    }
  };

  if (loading) return <Loading label="Loading key versions" />;

  return (
    <>
      <ErrorBanner error={error} onDismiss={() => setError(null)} />
      {notice ? (
        <Notice tone="success" title="Key rotated">
          {notice}
        </Notice>
      ) : null}

      <Notice tone="info" title="Metadata only">
        This screen shows fingerprints and lifecycle state. The key material itself lives in
        the Finance Decryption Service; the application database has no column that could
        hold it, and rotation is a request to that service rather than an operation
        performed here.
      </Notice>

      <div className="card">
        <h2>Rotate the CKKS key</h2>
        <p className="muted small">
          Rotation generates a new context and key pair inside the decryption service, marks
          the current version retired, and keeps the retired key so historical batches can
          still be decrypted for the retention period.
        </p>
        <div className="row">
          <div className="field" style={{ flex: 1, marginBottom: 0, minWidth: 240 }}>
            <label htmlFor="rotation-reason">Reason</label>
            <input
              id="rotation-reason"
              value={reason}
              placeholder="e.g. scheduled annual rotation"
              onChange={(event) => setReason(event.target.value)}
            />
          </div>
          <button type="button" onClick={() => void rotate()} disabled={busy}>
            {busy ? <span className="spinner" aria-hidden /> : null} Rotate key
          </button>
        </div>
      </div>

      {versions.length === 0 ? (
        <Empty>No key version has been registered yet.</Empty>
      ) : (
        <div className="card">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Version</th>
                  <th scope="col">Status</th>
                  <th scope="col">Context fingerprint</th>
                  <th scope="col">Public key fingerprint</th>
                  <th scope="col">Packing</th>
                  <th scope="col">Created</th>
                  <th scope="col">Retired</th>
                </tr>
              </thead>
              <tbody>
                {versions.map((version) => (
                  <tr key={version.key_version_uid}>
                    <td className="mono">{version.key_version_uid}</td>
                    <td>
                      <span
                        className={`pill ${
                          version.status === "active"
                            ? ""
                            : version.status === "revoked"
                              ? "danger"
                              : "neutral"
                        }`}
                      >
                        {version.status}
                      </span>
                    </td>
                    <td className="mono small">{shortHash(version.context_fingerprint, 10)}</td>
                    <td className="mono small">
                      {shortHash(version.public_key_fingerprint, 10)}
                    </td>
                    <td className="small mono">{version.packing_version}</td>
                    <td className="small muted">{timestamp(version.created_at)}</td>
                    <td className="small muted">{timestamp(version.retired_at)}</td>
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
