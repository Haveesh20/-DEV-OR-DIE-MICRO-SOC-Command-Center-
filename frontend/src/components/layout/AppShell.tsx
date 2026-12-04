import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertOctagon,
  AlertTriangle,
  Bell,
  Bot,
  CheckCircle2,
  ChevronDown,
  LayoutDashboard,
  LogOut,
  Monitor,
  Moon,
  Shield,
  Sliders,
  Sun,
  Terminal,
  Users,
  X,
} from "lucide-react";
import { NavLink, Outlet, useNavigate } from "react-router-dom";

import { useAuth } from "../../app/authContext";
import { useTheme } from "../../app/themeContext";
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

const AVATAR_RING: Record<string, string> = {
  ADMIN: "from-emerald-400 to-teal-500 text-zinc-950",
  ANALYST: "from-cyan-400 to-sky-500 text-zinc-950",
  USER: "from-emerald-400 to-teal-500 text-zinc-950",
};

export function AppShell() {
  const { user, isAdmin, isEndUser, logout } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();
  const [spikeAlert, setSpikeAlert] = useState<AnomalySpikeEvent | null>(null);
  const [profileOpen, setProfileOpen] = useState(false);
  const profileRef = useRef<HTMLDivElement>(null);

  const navItems = isEndUser
    ? userNavItems
    : staffNavItems.filter((item) => !item.adminOnly || isAdmin);

  const handleGlobalWsEvent = useCallback((msg: WSEnvelope) => {
    if (msg.event === "anomaly.spike") {
      setSpikeAlert(msg.data as AnomalySpikeEvent);
    }
  }, []);

  const wsStatus = useSOCWebSocket(handleGlobalWsEvent);

  useEffect(() => {
    const onClickOutside = (e: MouseEvent) => {
      if (profileRef.current && !profileRef.current.contains(e.target as Node)) {
        setProfileOpen(false);
      }
    };
    document.addEventListener("mousedown", onClickOutside);
    return () => document.removeEventListener("mousedown", onClickOutside);
  }, []);

  const handleLogout = () => {
    setProfileOpen(false);
    logout();
    navigate("/login", { replace: true });
  };

  const initials = user?.username ? user.username.slice(0, 2).toUpperCase() : "SO";
  const avatarGradient = (user && AVATAR_RING[user.role]) || AVATAR_RING.USER;

  const statusDot =
    wsStatus === "connected"
      ? "bg-emerald-400"
      : wsStatus === "connecting"
        ? "bg-emerald-400"
        : "bg-zinc-500";

  return (
    <div className="flex min-h-screen flex-col bg-[#070708] text-zinc-100">
      {/* Top Floating Pill Header */}
      <header className="mx-auto flex w-full max-w-[1440px] flex-wrap items-center justify-between gap-4 px-6 pt-5 pb-2">
        {/* Brand Pill: SOC */}
        <div className="flex items-center gap-3 rounded-full border border-white/[0.14] bg-[#141416] px-4 py-2 shadow-lg">
          <div className="flex h-7 w-7 items-center justify-center rounded-full bg-emerald-500/20 text-emerald-400">
            <Shield className="h-4 w-4" />
          </div>
          <span className="text-base font-bold tracking-tight text-white">SOC</span>
        </div>

        {/* Center Navigation Pills */}
        <nav className="flex flex-wrap items-center gap-1 rounded-full border border-white/[0.14] bg-[#141416] p-1.5 shadow-lg">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === "/" || item.to === "/incidents"}
                className={({ isActive }) =>
                  `flex items-center gap-2 rounded-full px-4 py-1.5 text-xs font-medium transition ${
                    isActive
                      ? "bg-emerald-400 font-semibold text-zinc-950 shadow-sm"
                      : "text-zinc-400 hover:bg-white/[0.05] hover:text-zinc-100"
                  }`
                }
              >
                <Icon className="h-3.5 w-3.5" />
                <span>{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        {/* Right Controls: Live Status + Bell + Profile Circle */}
        <div className="flex items-center gap-2.5">
          <div
            title={`WebSocket: ${wsStatus}`}
            className="hidden items-center gap-2 rounded-full border border-white/[0.06] bg-[#141416] px-3.5 py-2 text-xs text-zinc-300 sm:flex"
          >
            <span className={`h-2 w-2 rounded-full ${statusDot}`} />
            <span className="font-medium">
              {wsStatus === "connected" ? "Live" : wsStatus === "connecting" ? "Syncing" : "Offline"}
            </span>
          </div>

          <button
            type="button"
            onClick={toggleTheme}
            title={theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
            aria-label="Toggle Light/Dark Mode"
            className="flex h-10 w-10 items-center justify-center rounded-full border border-white/[0.12] bg-[#141416] text-zinc-300 transition hover:border-white/25 hover:text-white"
          >
            {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>

          <button
            type="button"
            onClick={() => navigate(isEndUser ? "/my-activity" : "/incidents")}
            title="Alerts & Incidents"
            className="relative flex h-10 w-10 items-center justify-center rounded-full border border-white/[0.06] bg-[#141416] text-zinc-300 transition hover:border-white/20 hover:text-white"
          >
            <Bell className="h-4 w-4" />
            {spikeAlert && (
              <span className="absolute right-2.5 top-2.5 h-2 w-2 rounded-full bg-rose-500" />
            )}
          </button>

          {/* Profile Avatar Circle + Dropdown */}
          <div className="relative" ref={profileRef}>
            <button
              type="button"
              onClick={() => setProfileOpen((o) => !o)}
              aria-label="Open account menu"
              className="flex items-center gap-2 rounded-full border border-white/[0.08] bg-[#141416] p-1 pr-2.5 transition hover:border-white/25"
            >
              <div
                className={`flex h-8 w-8 items-center justify-center rounded-full bg-gradient-to-br text-xs font-bold ${avatarGradient}`}
              >
                {initials}
              </div>
              <ChevronDown className="h-3.5 w-3.5 text-zinc-400" />
            </button>

            {profileOpen && user && (
              <div className="absolute right-0 z-50 mt-2 w-64 rounded-2xl border border-white/[0.08] bg-[#161618] p-4 shadow-2xl">
                <div className="flex items-center gap-3 border-b border-white/[0.06] pb-3">
                  <div
                    className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-gradient-to-br text-sm font-bold ${avatarGradient}`}
                  >
                    {initials}
                  </div>
                  <div className="min-w-0">
                    <div className="truncate text-sm font-semibold text-white">
                      {user.username}
                    </div>
                    <div className="truncate text-xs text-zinc-400">{user.email}</div>
                  </div>
                </div>

                <div className="my-3 flex items-center justify-between text-xs">
                  <span className="text-zinc-400">Account Type</span>
                  <RoleBadge role={user.role} />
                </div>

                {user.system_id && (
                  <div className="mb-3 flex items-center justify-between text-xs">
                    <span className="text-zinc-400">System ID</span>
                    <span className="font-mono text-zinc-200">{user.system_id}</span>
                  </div>
                )}

                <button
                  type="button"
                  onClick={handleLogout}
                  className="flex w-full items-center justify-center gap-2 rounded-xl border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs font-semibold text-rose-300 transition hover:bg-rose-500/20"
                >
                  <LogOut className="h-3.5 w-3.5" />
                  Log Out
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      {spikeAlert && (
        <div className="mx-auto mt-2 w-full max-w-[1440px] px-6">
          <div className="flex items-center justify-between rounded-2xl border border-rose-500/40 bg-rose-500/15 px-5 py-2.5 text-xs text-rose-200">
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
              className="rounded-full p-1 text-rose-300 hover:bg-rose-500/20"
              aria-label="Dismiss anomaly alert"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      )}

      <main className="mx-auto w-full max-w-[1440px] flex-1 px-6 py-5">
        <Outlet />
      </main>
    </div>
  );
}
