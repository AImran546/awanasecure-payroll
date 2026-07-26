import { useCallback, useEffect, useMemo, useState } from "react";

import {
  ErrorBanner,
  Lifecycle,
  Loading,
  Notice,
  StatusPill,
  StepUpDialog,
} from "../components/common";
import { api } from "../lib/api";
import {
  base64ToBytes,
  batchCiphertextHash,
  canonicalBytes,
  moneyString,
} from "../lib/canonical";
import { BrowserEncryptor, encryptionSupported, type CryptoContext } from "../lib/ckks";
import { bytes as formatBytes, money, periodLabel, shortHash } from "../lib/format";
import { batchTotals, calculatePayroll, toSlotComponents } from "../lib/payroll";
import { signCanonical, unwrapSigningKey, verifyLocally, type SigningKeyMaterial } from "../lib/signing";
import type { Batch } from "../lib/types";
import { useAuth } from "../state/AuthContext";
import { useDraft } from "../state/DraftContext";

interface Evidence {
  ciphertextHash: string;
  controlTotal: string;
  lineCount: number;
  totalBytes: number;
  encryptMs: number;
  signMs: number;
  keyVersion: string;
  signatureB64: string;
}

export default function VerifyAndSignPage() {
  const { identity } = useAuth();
  const { draft, clear, clearedReason } = useDraft();

  const [batch, setBatch] = useState<Batch | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [stage, setStage] = useState<string | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [evidence, setEvidence] = useState<Evidence | null>(null);
  const [support, setSupport] = useState<{ ok: boolean; reason?: string } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const listing = await api.get<{ batches: Batch[] }>("/api/v1/payroll/batches", {
        limit: 25,
      });
      const pending = (listing.batches ?? []).find(
        (item) => item.status === "pending_hr_check",
      );
      setBatch(pending ?? null);
      setError(null);
    } catch (caught) {
      setError(caught);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
    void encryptionSupported().then(setSupport);
  }, [load]);

  const calculations = useMemo(
    () => draft.rows.map((row) => calculatePayroll(row)),
    [draft.rows],
  );
  const totals = useMemo(() => batchTotals(calculations), [calculations]);

  const makerId = batch?.actors?.hr_maker?.user_id ?? null;
  const sameUser = makerId !== null && makerId === identity?.user.id;
  const draftMatchesBatch =
    batch !== null && draft.batchUid === batch.batch_uid && draft.rows.length > 0;

  /** Encrypt, hash, sign, submit -- FR5 and FR6 in one transaction. */
  const verifyAndSign = async ({
    nonce,
    signingPassphrase,
  }: {
    nonce: string;
    signingPassphrase: string;
  }) => {
    if (batch === null || identity === null || makerId === null) return;
    setBusy(true);
    setError(null);
    let encryptor: BrowserEncryptor | null = null;

    try {
      setStage("Fetching the published CKKS context");
      const context = await api.get<CryptoContext>("/api/v1/system/crypto-context");

      setStage("Encrypting salary components in this browser");
      const encryptStarted = performance.now();
      encryptor = await BrowserEncryptor.create(context);
      const lines = calculations.map((row) =>
        encryptor!.encryptComponents(row.employeeId, toSlotComponents(row)),
      );
      const encryptMs = performance.now() - encryptStarted;
      const totalBytes = lines.reduce((sum, line) => sum + line.bytes, 0);

      setStage("Hashing the ciphertext batch");
      const ciphertextHash = await batchCiphertextHash(
        lines.map((line) => ({ employeeId: line.employeeId, ciphertext: line.ciphertext })),
      );
      const controlTotal = moneyString(totals.netPay);

      setStage("Unwrapping your approval key");
      const material = await api.get<SigningKeyMaterial>("/api/v1/auth/signing-key");
      const signStarted = performance.now();
      const privateKey = await unwrapSigningKey(material, signingPassphrase);

      const payload = {
        batch_uid: batch.batch_uid,
        ciphertext_hash: ciphertextHash,
        employee_ids: lines.map((line) => line.employeeId).sort((a, b) => a - b),
        key_version_uid: context.key_version_uid,
        line_count: lines.length,
        maker_user_id: makerId,
        nonce,
        packing_version: context.packing_version,
        period_month: batch.period_month,
        period_year: batch.period_year,
        signed_control_total: controlTotal,
        signer_user_id: identity.user.id,
        stage: "hr_verification",
      };

      setStage("Signing the batch");
      const canonical = canonicalBytes(payload);
      const signatureB64 = await signCanonical(privateKey, canonical);
      const signMs = performance.now() - signStarted;

      if (!(await verifyLocally(material.public_key_b64, canonical, signatureB64))) {
        throw new Error(
          "The signature did not verify against your own public key. Nothing was submitted.",
        );
      }

      setStage("Submitting ciphertext and signature");
      await api.post(`/api/v1/payroll/batches/${batch.batch_uid}/sign`, {
        step_up_nonce: nonce,
        signed_control_total: controlTotal,
        ciphertext_hash: ciphertextHash,
        canonical_payload: payload,
        signature_b64: signatureB64,
        lines: lines.map((line) => ({
          employee_id: line.employeeId,
          ciphertext_b64: line.ciphertextB64,
        })),
      });

      setEvidence({
        ciphertextHash,
        controlTotal,
        lineCount: lines.length,
        totalBytes,
        encryptMs,
        signMs,
        keyVersion: context.key_version_uid,
        signatureB64,
      });

      // FR5: the plaintext goes now, not when the user navigates away.
      clear("Encrypted and submitted. The plaintext draft has been cleared.");
      setDialogOpen(false);
      await load();
    } catch (caught) {
      // The draft is deliberately left intact so the Checker can retry after a
      // network failure without the Maker re-keying everything.
      setError(caught);
    } finally {
      encryptor?.dispose();
      setStage(null);
      setBusy(false);
    }
  };

  if (loading) return <Loading label="Looking for a batch awaiting verification" />;

  return (
    <>
      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      {support && !support.ok ? (
        <Notice tone="danger" title="This browser cannot encrypt">
          {support.reason}
        </Notice>
      ) : null}

      {clearedReason ? (
        <Notice tone="success" title="Plaintext cleared">
          {clearedReason} The salary values are gone from this page&rsquo;s state and were
          never written to browser storage. A managed JavaScript runtime cannot guarantee
          the bytes have left physical memory; that limitation is documented rather than
          claimed away.
        </Notice>
      ) : null}

      {evidence ? (
        <div className="card">
          <h2>Encryption evidence</h2>
          <p className="muted small">
            This is what left the browser. No salary figure is among it.
          </p>
          <dl className="evidence grid three">
            <div>
              <dt>Ciphertext hash</dt>
              <dd className="mono">{shortHash(evidence.ciphertextHash, 20)}</dd>
            </div>
            <div>
              <dt>Signed control total</dt>
              <dd>{money(evidence.controlTotal)}</dd>
            </div>
            <div>
              <dt>Key version</dt>
              <dd className="mono">{evidence.keyVersion}</dd>
            </div>
            <div>
              <dt>Lines encrypted</dt>
              <dd>{evidence.lineCount}</dd>
            </div>
            <div>
              <dt>Ciphertext transmitted</dt>
              <dd>{formatBytes(evidence.totalBytes)}</dd>
            </div>
            <div>
              <dt>Encryption time</dt>
              <dd>{evidence.encryptMs.toFixed(0)} ms</dd>
            </div>
            <div>
              <dt>Signature</dt>
              <dd className="mono">{shortHash(evidence.signatureB64, 16)}</dd>
            </div>
            <div>
              <dt>Signing time</dt>
              <dd>{evidence.signMs.toFixed(0)} ms</dd>
            </div>
            <div>
              <dt>Signature bytes</dt>
              <dd>{base64ToBytes(evidence.signatureB64).length} (ECDSA P-256, P1363)</dd>
            </div>
          </dl>
        </div>
      ) : null}

      {batch === null ? (
        <Notice tone="info" title="Nothing to verify">
          No payroll batch is currently awaiting HR verification.
        </Notice>
      ) : (
        <div className="card">
          <div className="spread">
            <div>
              <h2>
                {periodLabel(batch.period_year, batch.period_month)} &middot;{" "}
                <span className="mono">{batch.batch_uid}</span>
              </h2>
              <p className="muted small">
                Prepared by {batch.actors?.hr_maker?.full_name ?? "an HR Maker"} &middot;{" "}
                {batch.employee_count} employees
              </p>
            </div>
            <StatusPill status={batch.status} />
          </div>
          <div style={{ marginTop: 12 }}>
            <Lifecycle status={batch.status} />
          </div>

          {sameUser ? (
            <Notice tone="danger" title="You prepared this batch">
              Segregation of duties requires the Checker to be a different person from the
              Maker. The server rejects a signature from the preparer, so this batch must
              be verified by another HR Checker.
            </Notice>
          ) : null}

          {!draftMatchesBatch ? (
            <Notice tone="warn" title="No draft is present in this browser">
              The plaintext draft is never sent to the server, so it can only be verified in
              the browser session the HR Maker prepared it in. Ask the Maker to reopen the
              payroll entry screen on this machine and hand over without closing the tab.
            </Notice>
          ) : null}
        </div>
      )}

      {draftMatchesBatch && batch !== null ? (
        <div className="card">
          <h2>Verify against the source documents</h2>
          <p className="muted small">
            Check each line against the approved timesheets, claim receipts and the salary
            instruction before signing. After signing, the batch becomes immutable.
          </p>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Employee</th>
                  <th scope="col" className="num">Gross</th>
                  <th scope="col" className="num">Overtime</th>
                  <th scope="col" className="num">Deductions</th>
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
                    <td className="num">{money(row.grossPay)}</td>
                    <td className="num">{money(row.overtimePay)}</td>
                    <td className="num">{money(row.totalDeductions)}</td>
                    <td className="num">
                      <strong>{money(row.netPay)}</strong>
                    </td>
                  </tr>
                ))}
              </tbody>
              <tfoot>
                <tr>
                  <td colSpan={4}>Control total to be signed</td>
                  <td className="num">{money(totals.netPay)}</td>
                </tr>
              </tfoot>
            </table>
          </div>

          <div className="row" style={{ marginTop: 16 }}>
            <button
              type="button"
              onClick={() => setDialogOpen(true)}
              disabled={busy || sameUser || (support !== null && !support.ok)}
            >
              {busy ? <span className="spinner" aria-hidden /> : null} Verify &amp; sign
            </button>
            <span className="small muted" aria-live="polite">
              {stage ?? "Encrypts with CKKS, signs with your approval key, then submits."}
            </span>
          </div>
        </div>
      ) : null}

      <StepUpDialog
        open={dialogOpen}
        action="batch.verify_and_sign"
        batchUid={batch?.batch_uid}
        title="Verify and sign this payroll batch"
        description="Re-authenticate, then unwrap your approval key. Signing encrypts every line and makes the batch immutable."
        requireSigningPassphrase
        confirmLabel="Encrypt and sign"
        confirmations={[
          "I have checked every line against the approved source documents.",
          "I understand a signed batch cannot be edited and must be corrected by void-and-replace.",
        ]}
        onCancel={() => setDialogOpen(false)}
        onConfirm={verifyAndSign}
      />
    </>
  );
}
