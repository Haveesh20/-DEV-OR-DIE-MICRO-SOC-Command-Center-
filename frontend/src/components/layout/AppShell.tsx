import { useCallback, useState } from "react";
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  Bot,
  CheckCircle2,
  LayoutDashboard,
  LogOut,
  Monitor,
  Shield,
  Sliders,
  Terminal,
  Users,
  X,
} from "lucide-react";
import { NavLink, Outlet } from "react-router-dom";

import { useAuth } from "../../app/authContext";
import { useSOCWebSocket, type WSEnvelope } from "../../services/websocket";
import type { AnomalySpikeEvent } from "../../types/soc";
import { RoleBadge } from "./RoleBadge";

const staffNavItems = [
  { to: "/", label: "Overview", icon: LayoutDashboard, adminOnly: false },
  { to: "/logs", label: "Live Logs", icon: Terminal, adminOnly: false },
  { to: "/incidents", label: "Incidents", icon: AlertTriangle, adminOnly: false },
  { to: "/incidents/resolved", label: "Resolved Archive", icon: CheckCircle2, adminOnly: false },
  { to: "/admin/rules", label: "Rules & Simulator", icon: Sliders, adminOnly: true },
  { to: "/admin/users", label: "Users & RBAC", icon: Users, adminOnly: true },
];

const userNavItems = [
  { to: "/my-activity", label: "My System Logs", icon: Monitor, adminOnly: false },
  { to: "/my-resolved", label: "Resolved Incidents", icon: CheckCircle2, adminOnly: false },
  { to: "/my-chat", label: "Activity Chatbot", icon: Bot, adminOnly: false },
];

export function AppShell() {
  const { user, isAdmin, isEndUser, logout } = useAuth();
  const [spikeAlert, setSpikeAlert] = useState<AnomalySpikeEvent | null>(null);

  const navItems = isEndUser
    ? userNavItems
    : staffNavItems.filter((item) => !item.adminOnly || isAdmin);

  const handleGlobalWsEvent = useCallback((msg: WSEnvelope) => {
    if (msg.event === "anomaly.spike") {
      setSpikeAlert(msg.data as AnomalySpikeEvent);
    }
  }, []);

  const wsStatus = useSOCWebSocket(handleGlobalWsEvent);

  const statusBadge =
    wsStatus === "connected"
      ? { dot: "bg-emerald-400", text: "text-emerald-400", label: "Live Stream Connected" }
      : wsStatus === "connecting"
        ? { dot: "bg-amber-400", text: "text-amber-400", label: "Connecting Stream..." }
        : { dot: "bg-slate-500", text: "text-slate-400", label: "Stream Reconnecting" };

  return (
    <div className="flex min-h-screen bg-slate-950 text-slate-100">
      <aside className="flex w-64 shrink-0 flex-col border-r border-slate-800 bg-slate-900/70">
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
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/" || item.to === "/incidents"}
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
                <div className="truncate text-xs text-slate-400">
                  {user.system_id ? `System: ${user.system_id}` : user.email}
                </div>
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

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 items-center justify-between border-b border-slate-800 bg-slate-900/40 px-6">
          <div className="flex items-center gap-2.5 text-xs">
            <Activity className={`h-4 w-4 ${statusBadge.text}`} />
            <span className={`h-2 w-2 rounded-full ${statusBadge.dot}`} />
            <span className={`font-medium ${statusBadge.text}`}>{statusBadge.label}</span>
          </div>
          <div className="text-xs text-slate-500">Team Estus — DEV OR DIE</div>
        </header>

        {spikeAlert && (
          <div className="flex items-center justify-between border-b border-rose-500/40 bg-rose-500/15 px-6 py-2.5 text-xs text-rose-200">
            <div className="flex items-center gap-2">
              <AlertOctagon className="h-4 w-4 shrink-0 text-rose-400" />
              <span>
                <strong>ANOMALY SPIKE DETECTED:</strong> {spikeAlert.current_rate} events/min
                (baseline {spikeAlert.baseline_mean}/min, z-score {spikeAlert.z_score})
              </span>
            </div>
            <button
              type="button"
              onClick={() => setSpikeAlert(null)}
              className="rounded p-1 text-rose-300 hover:bg-rose-500/20"
              aria-label="Dismiss anomaly alert"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}

        <main className="flex-1 p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
