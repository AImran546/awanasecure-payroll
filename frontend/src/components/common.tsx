import { useEffect, useRef, useState, type ReactNode } from "react";

import { ApiError } from "../lib/api";
import { humaniseStatus } from "../lib/format";
import { useAuth } from "../state/AuthContext";

export function StatusPill({ status }: { status: string }) {
  const tone =
    status === "paid" || status === "approved" || status === "decrypted"
      ? ""
      : status === "rejected" || status === "voided"
        ? "danger"
        : status === "draft"
          ? "neutral"
          : status.startsWith("pending")
            ? "warn"
            : "violet";
  return <span className={`pill ${tone}`}>{humaniseStatus(status)}</span>;
}

export function ErrorBanner({ error, onDismiss }: { error: unknown; onDismiss?: () => void }) {
  if (!error) return null;
  const isApi = error instanceof ApiError;
  const message = error instanceof Error ? error.message : String(error);
  return (
    <div className="banner danger" role="alert">
      <div style={{ flex: 1 }}>
        <strong>{isApi ? humaniseStatus((error as ApiError).code) : "Something went wrong"}</strong>
        <div className="small">{message}</div>
      </div>
      {onDismiss ? (
        <button type="button" className="ghost small" onClick={onDismiss}>
          Dismiss
        </button>
      ) : null}
    </div>
  );
}

export function Notice({
  tone = "info",
  title,
  children,
}: {
  tone?: "info" | "warn" | "danger" | "success";
  title?: string;
  children: ReactNode;
}) {
  return (
    <div className={`banner ${tone}`} role={tone === "danger" ? "alert" : "status"}>
      <div>
        {title ? <strong>{title}</strong> : null}
        <div className="small">{children}</div>
      </div>
    </div>
  );
}

export function Loading({ label = "Loading" }: { label?: string }) {
  return (
    <div className="card" aria-live="polite">
      <span className="muted">{label}…</span>
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="card center muted" style={{ padding: 32 }}>
      {children}
    </div>
  );
}

/** The lifecycle strip from the demonstrator, driven by the real status. */
const STAGES: Array<{ key: string; label: string; matches: string[] }> = [
  { key: "draft", label: "Draft", matches: ["draft"] },
  { key: "check", label: "HR check", matches: ["pending_hr_check"] },
  { key: "signed", label: "Signed & encrypted", matches: ["signed", "computed"] },
  {
    key: "finance",
    label: "Finance approval",
    matches: ["pending_finance_maker", "pending_finance_checker", "pending_finance_approver"],
  },
  { key: "release", label: "Approved", matches: ["approved_for_release"] },
  { key: "decrypted", label: "Decrypted", matches: ["decrypted"] },
  { key: "paid", label: "Paid", matches: ["paid"] },
];

export function Lifecycle({ status }: { status: string }) {
  const activeIndex = STAGES.findIndex((stage) => stage.matches.includes(status));
  return (
    <div className="steps" role="list" aria-label="Payroll batch lifecycle">
      {STAGES.map((stage, index) => {
        const state =
          activeIndex < 0 ? "" : index < activeIndex ? "done" : index === activeIndex ? "current" : "";
        return (
          <span key={stage.key} className={`step ${state}`} role="listitem">
            <span className="dot" aria-hidden>
              {index + 1}
            </span>
            {stage.label}
          </span>
        );
      })}
    </div>
  );
}

/**
 * Step-up re-authentication (FR6, FR10).
 *
 * Collects the password, and optionally the signing passphrase, at the moment
 * of a sensitive action. The signing passphrase is handed straight to the
 * caller and never sent anywhere.
 */
export function StepUpDialog({
  open,
  action,
  title,
  description,
  batchUid,
  requireSigningPassphrase = false,
  confirmLabel = "Confirm",
  confirmations = [],
  onCancel,
  onConfirm,
}: {
  open: boolean;
  action: string;
  title: string;
  description: string;
  batchUid?: string;
  requireSigningPassphrase?: boolean;
  confirmLabel?: string;
  confirmations?: string[];
  onCancel: () => void;
  onConfirm: (result: { nonce: string; signingPassphrase: string }) => void | Promise<void>;
}) {
  const { stepUp, identity } = useAuth();
  const [password, setPassword] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [checked, setChecked] = useState<boolean[]>(() => confirmations.map(() => false));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const firstField = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setPassword("");
      setPassphrase("");
      setChecked(confirmations.map(() => false));
      setError(null);
      firstField.current?.focus();
    }
    // confirmations is a literal at every call site; re-running on identity is
    // enough to reset the form when the dialog reopens.
  }, [open, identity]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!open) return null;

  const allConfirmed = checked.every(Boolean);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const nonce = await stepUp(action, password, batchUid);
      setPassword("");
      await onConfirm({ nonce, signingPassphrase: passphrase });
      setPassphrase("");
    } catch (caught) {
      setError((caught as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="backdrop" role="dialog" aria-modal="true" aria-labelledby="stepup-title">
      <form className="dialog" onSubmit={submit}>
        <h2 id="stepup-title">{title}</h2>
        <p className="muted small">{description}</p>

        {confirmations.map((text, index) => (
          <label key={text} className="row small" style={{ fontWeight: 400, marginBottom: 10 }}>
            <input
              type="checkbox"
              checked={checked[index] ?? false}
              onChange={(event) =>
                setChecked((current) =>
                  current.map((value, position) =>
                    position === index ? event.target.checked : value,
                  ),
                )
              }
              style={{ width: "auto" }}
            />
            <span>{text}</span>
          </label>
        ))}

        <div className="field">
          <label htmlFor="stepup-password">
            Confirm your password ({identity?.user.username})
          </label>
          <input
            id="stepup-password"
            ref={firstField}
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            required
          />
        </div>

        {requireSigningPassphrase ? (
          <div className="field">
            <label htmlFor="stepup-passphrase">Signing passphrase</label>
            <input
              id="stepup-passphrase"
              type="password"
              autoComplete="off"
              value={passphrase}
              onChange={(event) => setPassphrase(event.target.value)}
              required
            />
            <div className="hint">
              Unwraps your approval key in this browser. It is never transmitted, so the
              server can verify your signature but cannot produce one.
            </div>
          </div>
        ) : null}

        {error ? (
          <div className="banner danger small" role="alert">
            {error}
          </div>
        ) : null}

        <div className="row" style={{ justifyContent: "flex-end", marginTop: 14 }}>
          <button type="button" className="secondary" onClick={onCancel} disabled={busy}>
            Cancel
          </button>
          <button type="submit" disabled={busy || !allConfirmed || password.length === 0}>
            {busy ? <span className="spinner" aria-hidden /> : null} {confirmLabel}
          </button>
        </div>
      </form>
    </div>
  );
}
