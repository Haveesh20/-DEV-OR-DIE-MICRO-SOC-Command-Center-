import type { ReactElement } from "react";
import { BrowserRouter, Navigate, Route, Routes, useLocation } from "react-router-dom";

import { AppShell } from "../components/layout/AppShell";
import { DashboardPage } from "../pages/DashboardPage";
import { IncidentDetailPage } from "../pages/IncidentDetailPage";
import { IncidentsPage } from "../pages/IncidentsPage";
import { LiveLogsPage } from "../pages/LiveLogsPage";
import { LoginPage } from "../pages/LoginPage";
import { ResolvedIncidentsPage } from "../pages/ResolvedIncidentsPage";
import { RulesAdminPage } from "../pages/RulesAdminPage";
import { UnauthorizedPage } from "../pages/UnauthorizedPage";
import { UserActivityPage } from "../pages/UserActivityPage";
import { UserChatbotPage } from "../pages/UserChatbotPage";
import { UserResolvedIncidentsPage } from "../pages/UserResolvedIncidentsPage";
import { UsersAdminPage } from "../pages/UsersAdminPage";
import { useAuth } from "./authContext";

function RequireAuth({ children }: { children: ReactElement }) {
  const { isAuthenticated, isLoading } = useAuth();
  const location = useLocation();

  if (isLoading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-slate-950 text-sm text-slate-400">
        Verifying SOC session...
      </div>
    );
  }

  if (!isAuthenticated) {
    return <Navigate to="/login" state={{ from: location.pathname }} replace />;
  }

  return children;
}

function RequireAdmin({ children }: { children: ReactElement }) {
  const { isAdmin } = useAuth();
  return isAdmin ? children : <UnauthorizedPage />;
}

function RequireStaff({ children }: { children: ReactElement }) {
  const { isAnalystOrAdmin, isEndUser } = useAuth();
  if (isEndUser) {
    return <Navigate to="/my-activity" replace />;
  }
  return isAnalystOrAdmin ? children : <UnauthorizedPage />;
}

function HomePage() {
  const { isEndUser } = useAuth();
  return isEndUser ? <Navigate to="/my-activity" replace /> : <DashboardPage />;
}

export function AppRouter() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route
          path="/"
          element={
            <RequireAuth>
              <AppShell />
            </RequireAuth>
          }
        >
          <Route index element={<HomePage />} />
          <Route
            path="logs"
            element={
              <RequireStaff>
                <LiveLogsPage />
              </RequireStaff>
            }
          />
          <Route
            path="incidents"
            element={
              <RequireStaff>
                <IncidentsPage />
              </RequireStaff>
            }
          />
          <Route
            path="incidents/resolved"
            element={
              <RequireStaff>
                <ResolvedIncidentsPage />
              </RequireStaff>
            }
          />
          <Route
            path="incidents/:id"
            element={
              <RequireStaff>
                <IncidentDetailPage />
              </RequireStaff>
            }
          />
          <Route path="my-activity" element={<UserActivityPage />} />
          <Route path="my-resolved" element={<UserResolvedIncidentsPage />} />
          <Route path="my-chat" element={<UserChatbotPage />} />
          <Route
            path="admin/rules"
            element={
              <RequireAdmin>
                <RulesAdminPage />
              </RequireAdmin>
            }
          />
          <Route
            path="admin/users"
            element={
              <RequireAdmin>
                <UsersAdminPage />
              </RequireAdmin>
            }
          />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  );
}
