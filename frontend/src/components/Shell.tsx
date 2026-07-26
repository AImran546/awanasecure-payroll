import { NavLink, Outlet, useLocation } from "react-router-dom";

import { useAuth } from "../state/AuthContext";
import { useDraft } from "../state/DraftContext";
import type { RoleCode } from "../lib/types";

interface NavItem {
  to: string;
  label: string;
  icon: string;
  roles: RoleCode[] | "all";
}

const NAVIGATION: NavItem[] = [
  { to: "/", label: "Overview", icon: "▦", roles: "all" },
  {
    to: "/employees",
    label: "Employees",
    icon: "◎",
    roles: ["hr_maker", "hr_checker", "hr_manager", "system_administrator"],
  },
  { to: "/operational", label: "Operational inputs", icon: "✓", roles: ["hr_maker", "hr_manager", "hr_checker"] },
  { to: "/payroll", label: "Payroll entry", icon: "RM", roles: ["hr_maker"] },
  { to: "/verify", label: "Verify & sign", icon: "⚿", roles: ["hr_checker"] },
  {
    to: "/finance",
    label: "Finance review",
    icon: "↗",
    roles: ["finance_maker", "finance_checker", "finance_approver"],
  },
  { to: "/bank", label: "Decryption & release", icon: "B", roles: ["finance_approver"] },
  {
    to: "/reports",
    label: "Reports",
    icon: "▤",
    roles: ["hr_maker", "hr_checker", "finance_maker", "finance_checker", "finance_approver"],
  },
  { to: "/audit", label: "Audit trail", icon: "◴", roles: "all" },
  { to: "/security", label: "Security centre", icon: "◇", roles: "all" },
  { to: "/admin/users", label: "Users & roles", icon: "⊙", roles: ["system_administrator"] },
  { to: "/admin/keys", label: "Key versions", icon: "⚷", roles: ["system_administrator"] },
];

/** Screens where a plaintext salary legitimately exists in this browser. */
const PLAINTEXT_ROUTES = ["/payroll", "/verify"];

export default function Shell() {
  const { identity, signOut } = useAuth();
  const { draft } = useDraft();
  const location = useLocation();

  if (identity === null) return null;
  const role = identity.user.role;

  const visible = NAVIGATION.filter(
    (item) => item.roles === "all" || item.roles.includes(role.code),
  );
  const insidePlaintext = PLAINTEXT_ROUTES.some((path) => location.pathname.startsWith(path));

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark" aria-hidden>
            A
          </span>
          <span>
            <strong>AwanaSecure</strong>
            <small>Encrypted payroll</small>
          </span>
        </div>

        <nav aria-label="Main">
          {visible.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === "/"}
              className={({ isActive }) => (isActive ? "active" : "")}
            >
              <span className="nav-icon" aria-hidden>
                {item.icon}
              </span>
              {item.label}
            </NavLink>
          ))}
        </nav>

        <div className="who">
          <div>
            <strong>{identity.user.full_name}</strong>
          </div>
          <div style={{ opacity: 0.75 }}>{role.name}</div>
          <div style={{ opacity: 0.6, fontSize: 12, marginTop: 4 }}>
            Sees plaintext: {role.sees_plaintext}
          </div>
          <button
            type="button"
            className="secondary small"
            style={{ marginTop: 10 }}
            onClick={() => void signOut()}
          >
            Sign out
          </button>
        </div>
      </aside>

      <div className="main">
        <div className={`boundary-strip ${insidePlaintext ? "plaintext" : ""}`}>
          <strong>{insidePlaintext ? "Plaintext boundary" : "Ciphertext boundary"}</strong>
          <span>
            {insidePlaintext
              ? "Salary figures exist in this browser only. They leave it as CKKS ciphertext."
              : "This screen never receives an individual salary figure."}
          </span>
          {draft.rows.length > 0 ? (
            <span className="pill warn" style={{ marginLeft: "auto" }}>
              Draft in memory: {draft.rows.length} employees
            </span>
          ) : null}
        </div>

        <div className="topbar">
          <div>
            <strong>{visible.find((item) => location.pathname.startsWith(item.to) && item.to !== "/")?.label ?? "Overview"}</strong>
            <div className="small muted">
              Signed in as {identity.user.username} &middot; {role.name}
            </div>
          </div>
          <div className="row">
            {identity.signing_key?.present ? (
              <span className="pill">Approval key registered</span>
            ) : (
              <span className="pill warn">No approval key</span>
            )}
          </div>
        </div>

        <main className="content">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
