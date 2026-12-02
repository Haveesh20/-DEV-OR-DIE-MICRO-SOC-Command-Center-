import {
  Activity,
  AlertTriangle,
  LayoutDashboard,
  LogOut,
  Shield,
  Sliders,
  Terminal,
  Users,
} from "lucide-react";
import { NavLink, Outlet } from "react-router-dom";

import { useAuth } from "../../app/authContext";
import { RoleBadge } from "./RoleBadge";

const navItems = [
  { to: "/", label: "Overview", icon: LayoutDashboard, adminOnly: false },
  { to: "/logs", label: "Live Logs", icon: Terminal, adminOnly: false },
  { to: "/incidents", label: "Incidents", icon: AlertTriangle, adminOnly: false },
  { to: "/admin/rules", label: "Detection Rules", icon: Sliders, adminOnly: true },
  { to: "/admin/users", label: "Users & RBAC", icon: Users, adminOnly: true },
];

export function AppShell() {
  const { user, isAdmin, logout } = useAuth();

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <aside className="flex w-64 flex-col border-r border-slate-800 bg-slate-900/70">
        <div className="flex items-center gap-3 border-b border-slate-800 px-5 py-4">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-cyan-500/15 text-cyan-400">
            <Shield className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-wide text-slate-100">SOC SENTINEL</div>
            <div className="text-[11px] text-slate-400">Micro-SOC Command Center</div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-3">
          {navItems
            .filter((item) => !item.adminOnly || isAdmin)
            .map((item) => {
              const Icon = item.icon;
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.to === "/"}
                  className={({ isActive }) =>
                    `flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition ${
                      isActive
                        ? "bg-cyan-500/15 text-cyan-300"
                        : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-100"
                    }`
                  }
                >
                  <Icon className="h-4 w-4" />
                  <span>{item.label}</span>
                </NavLink>
              );
            })}
        </nav>

        <div className="border-t border-slate-800 p-4">
          {user && (
            <div className="mb-3 flex items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="truncate text-sm font-medium text-slate-200">{user.username}</div>
                <div className="truncate text-xs text-slate-400">{user.email}</div>
              </div>
              <RoleBadge role={user.role} />
            </div>
          )}
          <button
            type="button"
            onClick={logout}
            className="flex w-full items-center justify-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-xs font-medium text-slate-300 transition hover:border-rose-500/50 hover:bg-rose-500/10 hover:text-rose-300"
          >
            <LogOut className="h-3.5 w-3.5" />
            Sign Out
          </button>
        </div>
      </aside>

      <div className="flex flex-1 flex-col">
        <header className="flex h-14 items-center justify-between border-b border-slate-800 bg-slate-900/40 px-6">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <Activity className="h-4 w-4 text-emerald-400" />
            <span>System Status:</span>
            <span className="font-medium text-emerald-400">Phase 1 Auth & Core Ready</span>
          </div>
          <div className="text-xs text-slate-500">Team Estus — DEV OR DIE</div>
        </header>

        <main className="flex-1 p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
