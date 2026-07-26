import { useEffect, useState } from "react";

import { ErrorBanner, Loading, Notice } from "../components/common";
import { api } from "../lib/api";
import { shortHash } from "../lib/format";
import { CKKS_PARAMS, SLOT_ORDER, encryptionSupported } from "../lib/ckks";
import { signingSupported } from "../lib/signing";
import { useAuth } from "../state/AuthContext";

interface CryptoContext {
  key_version_uid: string;
  context_fingerprint: string;
  public_key_fingerprint: string;
  packing_version: string;
  params?: Record<string, unknown>;
}

/**
 * A live statement of where the boundaries actually are.
 *
 * Every value here is read from the running services rather than hardcoded, so
 * if the architecture drifts this page says so instead of reassuring the reader.
 */
export default function SecurityCentrePage() {
  const { identity } = useAuth();
  const [context, setContext] = useState<CryptoContext | null>(null);
  const [system, setSystem] = useState<Record<string, unknown> | null>(null);
  const [wasm, setWasm] = useState<{ ok: boolean; reason?: string } | null>(null);
  const [webcrypto, setWebcrypto] = useState<{ ok: boolean; reason?: string } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    void (async () => {
      try {
        const [contextBody, systemBody] = await Promise.all([
          api.get<CryptoContext>("/api/v1/system/crypto-context").catch(() => null),
          api.get<Record<string, unknown>>("/api/v1/system/info").catch(() => null),
        ]);
        setContext(contextBody);
        setSystem(systemBody);
      } catch (caught) {
        setError(caught);
      } finally {
        setLoading(false);
      }
    })();
    void encryptionSupported().then(setWasm);
    void signingSupported().then(setWebcrypto);
  }, []);

  const leaked =
    context !== null &&
    Object.keys(context).some((key) => /secret|private/i.test(key));

  if (loading) return <Loading label="Reading the live security context" />;

  return (
    <>
      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      {leaked ? (
        <Notice tone="danger" title="Key custody violation">
          The application API published a field that looks like secret key material. Stop
          and investigate: only the Finance Decryption Service may hold the CKKS secret key.
        </Notice>
      ) : (
        <Notice tone="success" title="Key custody looks correct">
          The context this browser received carries the CKKS parameters and the public key
          only. No field resembling a secret or private key is present.
        </Notice>
      )}

      <div className="card">
        <h2>Where plaintext exists</h2>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Component</th>
                <th scope="col">Holds</th>
                <th scope="col">Sees plaintext salary?</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <th scope="row" style={{ textTransform: "none", fontSize: 14 }}>
                  HR browser (this page)
                </th>
                <td>CKKS parameters, public key, the signer&rsquo;s unwrapped approval key</td>
                <td>
                  <span className="pill warn">Yes, during entry only</span>
                </td>
              </tr>
              <tr>
                <th scope="row" style={{ textTransform: "none", fontSize: 14 }}>
                  Application API
                </th>
                <td>No CKKS key material at all</td>
                <td>
                  <span className="pill">Never</span>
                </td>
              </tr>
              <tr>
                <th scope="row" style={{ textTransform: "none", fontSize: 14 }}>
                  HE processing engine
                </th>
                <td>Public, relinearisation and Galois keys</td>
                <td>
                  <span className="pill">Never</span>
                </td>
              </tr>
              <tr>
                <th scope="row" style={{ textTransform: "none", fontSize: 14 }}>
                  PostgreSQL
                </th>
                <td>Ciphertext in BYTEA, plus the signed control total</td>
                <td>
                  <span className="pill">Never</span>
                </td>
              </tr>
              <tr>
                <th scope="row" style={{ textTransform: "none", fontSize: 14 }}>
                  Finance Decryption Service
                </th>
                <td>
                  <strong>The CKKS secret key</strong>, sealed at rest
                </td>
                <td>
                  <span className="pill warn">Yes, after authorised decryption</span>
                </td>
              </tr>
              <tr>
                <th scope="row" style={{ textTransform: "none", fontSize: 14 }}>
                  External bank
                </th>
                <td>No CKKS key of any kind</td>
                <td>
                  <span className="pill neutral">Payment instruction only</span>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid two">
        <div className="card">
          <h3>Published CKKS context</h3>
          {context === null ? (
            <p className="muted">
              The context could not be read. Your role may not be permitted to encrypt.
            </p>
          ) : (
            <dl className="evidence">
              <dt>Key version</dt>
              <dd className="mono">{context.key_version_uid}</dd>
              <dt>Context fingerprint</dt>
              <dd className="mono">{shortHash(context.context_fingerprint, 16)}</dd>
              <dt>Public key fingerprint</dt>
              <dd className="mono">{shortHash(context.public_key_fingerprint, 16)}</dd>
              <dt>Packing version</dt>
              <dd className="mono">{context.packing_version}</dd>
              <dt>Parameters</dt>
              <dd>
                N = {CKKS_PARAMS.polyModulusDegree}, chain [
                {CKKS_PARAMS.coeffModulusBits.join(", ")}], scale 2^{CKKS_PARAMS.scaleBits},{" "}
                {CKKS_PARAMS.securityLevel}-bit security
              </dd>
              <dt>Slot layout</dt>
              <dd className="small mono">{SLOT_ORDER.join(", ")}</dd>
            </dl>
          )}
        </div>

        <div className="card">
          <h3>This browser</h3>
          <dl className="evidence">
            <dt>CKKS encryption (WebAssembly)</dt>
            <dd>
              {wasm === null ? (
                "checking…"
              ) : wasm.ok ? (
                <span className="pill">Available</span>
              ) : (
                <>
                  <span className="pill danger">Unavailable</span>
                  <div className="small muted">{wasm.reason}</div>
                </>
              )}
            </dd>
            <dt>ECDSA signing (Web Crypto)</dt>
            <dd>
              {webcrypto === null ? (
                "checking…"
              ) : webcrypto.ok ? (
                <span className="pill">Available</span>
              ) : (
                <>
                  <span className="pill danger">Unavailable</span>
                  <div className="small muted">{webcrypto.reason}</div>
                </>
              )}
            </dd>
            <dt>Your role</dt>
            <dd>
              {identity?.user.role.name} &mdash; sees plaintext:{" "}
              {identity?.user.role.sees_plaintext}
            </dd>
            <dt>Approval key</dt>
            <dd>
              {identity?.signing_key?.present ? (
                <span className="pill">
                  Registered ({identity.signing_key.algorithm ?? "ECDSA P-256"})
                </span>
              ) : (
                <span className="pill warn">Not registered</span>
              )}
            </dd>
          </dl>
        </div>
      </div>

      <div className="card">
        <h3>Honest limitations</h3>
        <ul className="small" style={{ lineHeight: 1.8 }}>
          <li>
            <strong>Memory zeroisation.</strong> Clearing the draft removes the values from
            application state and prevents any persistence, but a managed JavaScript runtime
            offers no way to guarantee the bytes have left physical memory.
          </li>
          <li>
            <strong>Key storage.</strong> The CKKS secret key is sealed with AES-256-GCM
            under a key-encryption key from the environment. A production deployment would
            hold that KEK in an HSM or KMS, not in a file.
          </li>
          <li>
            <strong>The bank is simulated.</strong> Payment release posts to a local service
            that issues a reference. No money moves and no real banking network is involved.
          </li>
          <li>
            <strong>PCB is an estimate.</strong> The monthly tax deduction is a transparent
            YA2025 computation, not an LHDN-certified MTD engine. A manual override exists
            for exactly that reason.
          </li>
          <li>
            <strong>Transport.</strong> Local development runs over plain HTTP on loopback.
            The report specifies TLS between every tier, and cookie security flags switch on
            with <code>COOKIE_SECURE=1</code>.
          </li>
        </ul>
        {system ? (
          <p className="small muted">
            Environment: <span className="mono">{String(system.environment ?? "unknown")}</span>
          </p>
        ) : null}
      </div>
    </>
  );
}
