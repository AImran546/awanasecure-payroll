import { useState } from "react";

import { ErrorBanner } from "../components/common";
import { useAuth } from "../state/AuthContext";

export default function LoginPage() {
  const { signIn } = useAuth();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await signIn(username.trim(), password);
    } catch (caught) {
      setError(caught);
    } finally {
      setPassword("");
      setBusy(false);
    }
  };

  return (
    <div className="login-page">
      <section className="login-story">
        <div className="brand">
          <span className="brand-mark" aria-hidden>
            A
          </span>
          <span>
            <strong>AwanaSecure Payroll</strong>
            <small>Mas Awana Services Sdn Bhd</small>
          </span>
        </div>

        <div>
          <h1 style={{ fontSize: 34, lineHeight: 1.2, color: "#fff" }}>
            Payroll that stays encrypted while it is being calculated.
          </h1>
          <p style={{ opacity: 0.85, maxWidth: 460 }}>
            Salary components are encrypted in your browser with CKKS before they are
            transmitted. The processing server adds, subtracts and scales the ciphertext
            without ever holding a key that could open it.
          </p>
          <ul style={{ opacity: 0.85, lineHeight: 1.9, paddingLeft: 18, maxWidth: 460 }}>
            <li>Maker, Checker and Approver are always different people.</li>
            <li>Only the Finance Decryption Service holds the CKKS secret key.</li>
            <li>Every approval is a real signature; the audit log is hash-chained.</li>
          </ul>
        </div>

        <p className="small" style={{ opacity: 0.6 }}>
          Final-year project prototype. Synthetic data only.
        </p>
      </section>

      <section className="login-panel">
        <form className="login-card" onSubmit={submit}>
          <h2>Sign in</h2>
          <p className="muted small">
            Accounts are per person and per role. There is no shared password and no role
            selector: your permissions come from the account you sign in with.
          </p>

          <ErrorBanner error={error} onDismiss={() => setError(null)} />

          <div className="field">
            <label htmlFor="username">Username</label>
            <input
              id="username"
              name="username"
              autoComplete="username"
              autoFocus
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              required
            />
          </div>

          <div className="field">
            <label htmlFor="password">Password</label>
            <input
              id="password"
              name="password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              required
            />
          </div>

          <button type="submit" style={{ width: "100%" }} disabled={busy}>
            {busy ? <span className="spinner" aria-hidden /> : null} Sign in
          </button>

          <p className="hint" style={{ marginTop: 16 }}>
            Demo accounts are created by <code>scripts/seed.py</code>, which prints the
            usernames and the generated password. Repeated failures are rate limited and
            the account locks.
          </p>
        </form>
      </section>
    </div>
  );
}
