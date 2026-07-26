import { useCallback, useEffect, useState } from "react";

import { Empty, ErrorBanner, Loading, Notice } from "../components/common";
import { api } from "../lib/api";
import { timestamp } from "../lib/format";
import type { Role, User } from "../lib/types";

const BLANK = {
  username: "",
  email: "",
  full_name: "",
  password: "",
  role_code: "hr_maker",
};

export default function AdminUsersPage() {
  const [users, setUsers] = useState<User[]>([]);
  const [roles, setRoles] = useState<Role[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [form, setForm] = useState({ ...BLANK });
  const [busy, setBusy] = useState(false);
  const [showForm, setShowForm] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const [userBody, roleBody] = await Promise.all([
        api.get<{ users?: User[]; items?: User[] }>("/api/v1/admin/users", { limit: 100 }),
        api.get<{ roles?: Role[]; items?: Role[] }>("/api/v1/admin/roles"),
      ]);
      setUsers(userBody.users ?? userBody.items ?? []);
      setRoles(roleBody.roles ?? roleBody.items ?? []);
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

  const create = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post("/api/v1/admin/users", form);
      setForm({ ...BLANK });
      setShowForm(false);
      await load();
    } catch (caught) {
      setError(caught);
    } finally {
      setBusy(false);
    }
  };

  const setEnabled = async (user: User, enabled: boolean) => {
    setError(null);
    try {
      await api.post(`/api/v1/admin/users/${user.id}/${enabled ? "enable" : "disable"}`, {});
      await load();
    } catch (caught) {
      setError(caught);
    }
  };

  if (loading) return <Loading label="Loading users" />;

  return (
    <>
      <ErrorBanner error={error} onDismiss={() => setError(null)} />

      <Notice tone="info" title="Administration without payroll access">
        A System Administrator manages accounts, roles and key-version metadata. There is no
        route in this application that lets that role read payroll ciphertext or reach the
        CKKS secret key, and the endpoints they can call are unchanged by their power over
        user records.
      </Notice>

      <div className="card">
        <div className="spread">
          <h2>Users</h2>
          <button type="button" onClick={() => setShowForm((open) => !open)}>
            {showForm ? "Close" : "Add user"}
          </button>
        </div>

        {showForm ? (
          <form onSubmit={create} style={{ marginTop: 14 }}>
            <div className="grid three">
              <div className="field">
                <label htmlFor="new-username">Username</label>
                <input
                  id="new-username"
                  required
                  value={form.username}
                  onChange={(event) => setForm({ ...form, username: event.target.value })}
                />
              </div>
              <div className="field">
                <label htmlFor="new-email">Email</label>
                <input
                  id="new-email"
                  type="email"
                  required
                  value={form.email}
                  onChange={(event) => setForm({ ...form, email: event.target.value })}
                />
              </div>
              <div className="field">
                <label htmlFor="new-name">Full name</label>
                <input
                  id="new-name"
                  required
                  value={form.full_name}
                  onChange={(event) => setForm({ ...form, full_name: event.target.value })}
                />
              </div>
              <div className="field">
                <label htmlFor="new-role">Role</label>
                <select
                  id="new-role"
                  value={form.role_code}
                  onChange={(event) => setForm({ ...form, role_code: event.target.value })}
                >
                  {roles.map((role) => (
                    <option key={role.code} value={role.code}>
                      {role.name}
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label htmlFor="new-password">Initial password</label>
                <input
                  id="new-password"
                  type="password"
                  required
                  minLength={12}
                  value={form.password}
                  onChange={(event) => setForm({ ...form, password: event.target.value })}
                />
                <div className="hint">
                  At least 12 characters with upper case, lower case, a digit and a symbol.
                </div>
              </div>
            </div>
            <button type="submit" disabled={busy}>
              {busy ? <span className="spinner" aria-hidden /> : null} Create user
            </button>
          </form>
        ) : null}
      </div>

      {users.length === 0 ? (
        <Empty>No users found.</Empty>
      ) : (
        <div className="card">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Username</th>
                  <th scope="col">Name</th>
                  <th scope="col">Role</th>
                  <th scope="col">Sees plaintext</th>
                  <th scope="col">Status</th>
                  <th scope="col">Last sign-in</th>
                  <th scope="col" />
                </tr>
              </thead>
              <tbody>
                {users.map((user) => (
                  <tr key={user.id}>
                    <td className="mono">{user.username}</td>
                    <td>{user.full_name}</td>
                    <td>{user.role?.name ?? "-"}</td>
                    <td className="small muted">{user.role?.sees_plaintext ?? "-"}</td>
                    <td>
                      <span className={`pill ${user.active ? "" : "danger"}`}>
                        {user.active ? "Active" : "Disabled"}
                      </span>
                    </td>
                    <td className="small muted">{timestamp(user.last_login_at)}</td>
                    <td>
                      <button
                        type="button"
                        className="secondary small"
                        onClick={() => void setEnabled(user, !user.active)}
                      >
                        {user.active ? "Disable" : "Enable"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="small muted" style={{ marginTop: 10 }}>
            Disabling an account revokes its sessions immediately; the next request from that
            user is refused even if their access token has not expired.
          </p>
        </div>
      )}
    </>
  );
}
