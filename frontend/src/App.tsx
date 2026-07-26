import { Navigate, Route, Routes } from "react-router-dom";

import Shell from "./components/Shell";
import { Loading } from "./components/common";
import AdminKeysPage from "./pages/AdminKeysPage";
import AdminUsersPage from "./pages/AdminUsersPage";
import AuditPage from "./pages/AuditPage";
import BankPortalPage from "./pages/BankPortalPage";
import DashboardPage from "./pages/DashboardPage";
import EmployeesPage from "./pages/EmployeesPage";
import FinancePage from "./pages/FinancePage";
import LoginPage from "./pages/LoginPage";
import OperationalPage from "./pages/OperationalPage";
import PayrollEntryPage from "./pages/PayrollEntryPage";
import ReportsPage from "./pages/ReportsPage";
import SecurityCentrePage from "./pages/SecurityCentrePage";
import VerifyAndSignPage from "./pages/VerifyAndSignPage";
import { useAuth } from "./state/AuthContext";
import type { RoleCode } from "./lib/types";

/**
 * Route guard.
 *
 * This is presentation only. Every endpoint behind these screens re-checks the
 * caller's role server-side, so removing this component would change what the
 * user sees and nothing about what they can do.
 */
function RequireRole({ roles, children }: { roles: RoleCode[]; children: React.ReactNode }) {
  const { identity } = useAuth();
  if (identity === null) return <Navigate to="/login" replace />;
  if (!roles.includes(identity.user.role.code)) {
    return (
      <div className="banner warn" role="alert">
        <div>
          <strong>Not available to your role</strong>
          <div className="small">
            {identity.user.role.name} is not permitted to open this screen. The server
            enforces the same rule on every request.
          </div>
        </div>
      </div>
    );
  }
  return <>{children}</>;
}

export default function App() {
  const { identity, loading } = useAuth();

  if (loading) {
    return (
      <div style={{ padding: 40 }}>
        <Loading label="Checking your session" />
      </div>
    );
  }

  if (identity === null) {
    return (
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route path="*" element={<Navigate to="/login" replace />} />
      </Routes>
    );
  }

  return (
    <Routes>
      <Route path="/login" element={<Navigate to="/" replace />} />
      <Route element={<Shell />}>
        <Route index element={<DashboardPage />} />
        <Route
          path="employees"
          element={
            <RequireRole roles={["hr_maker", "hr_checker", "hr_manager", "system_administrator"]}>
              <EmployeesPage />
            </RequireRole>
          }
        />
        <Route
          path="operational"
          element={
            <RequireRole roles={["hr_maker", "hr_manager", "hr_checker"]}>
              <OperationalPage />
            </RequireRole>
          }
        />
        <Route
          path="payroll"
          element={
            <RequireRole roles={["hr_maker"]}>
              <PayrollEntryPage />
            </RequireRole>
          }
        />
        <Route
          path="verify"
          element={
            <RequireRole roles={["hr_checker"]}>
              <VerifyAndSignPage />
            </RequireRole>
          }
        />
        <Route
          path="finance"
          element={
            <RequireRole roles={["finance_maker", "finance_checker", "finance_approver"]}>
              <FinancePage />
            </RequireRole>
          }
        />
        <Route
          path="bank"
          element={
            <RequireRole roles={["finance_approver"]}>
              <BankPortalPage />
            </RequireRole>
          }
        />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="audit" element={<AuditPage />} />
        <Route path="security" element={<SecurityCentrePage />} />
        <Route
          path="admin/users"
          element={
            <RequireRole roles={["system_administrator"]}>
              <AdminUsersPage />
            </RequireRole>
          }
        />
        <Route
          path="admin/keys"
          element={
            <RequireRole roles={["system_administrator"]}>
              <AdminKeysPage />
            </RequireRole>
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
