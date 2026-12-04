import { Moon, ShieldAlert, ShieldCheck, Sun, UserCheck, UserPlus } from "lucide-react";
import { useState, type FormEvent } from "react";
import { useLocation, useNavigate } from "react-router-dom";

import { useAuth } from "../app/authContext";
import { useTheme } from "../app/themeContext";
import { ApiError } from "../services/api";
import type { UserRole } from "../types/soc";

type AuthMode = "login" | "register";
type LoginRoleFilter = "AUTO" | UserRole;

const ROLE_OPTIONS: {
  value: UserRole;
  label: string;
  desc: string;
  accent: string;
}[] = [
  {
    value: "USER",
    label: "User",
    desc: "View my system's logs & chatbot",
    accent: "border-emerald-500/50 bg-emerald-500/15 text-emerald-300",
  },
  {
    value: "ANALYST",
    label: "Analyst",
    desc: "Triage logs & resolve incidents",
    accent: "border-emerald-500/50 bg-emerald-500/15 text-emerald-300",
  },
  {
    value: "ADMIN",
    label: "Admin",
    desc: "Full SOC, rules & RBAC control",
    accent: "border-emerald-500/50 bg-emerald-500/15 text-emerald-300",
  },
];

export function LoginPage() {
  const { login, register } = useAuth();
  const { theme, toggleTheme } = useTheme();
  const navigate = useNavigate();
  const location = useLocation();
  const from = (location.state as { from?: string } | null)?.from;

  const [mode, setMode] = useState<AuthMode>("login");

  // Login state
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [loginRole, setLoginRole] = useState<LoginRoleFilter>("AUTO");

  // Register state
  const [regUsername, setRegUsername] = useState("");
  const [regEmail, setRegEmail] = useState("");
  const [regFirstName, setRegFirstName] = useState("");
  const [regLastName, setRegLastName] = useState("");
  const [regPassword, setRegPassword] = useState("");
  const [regConfirmPassword, setRegConfirmPassword] = useState("");
  const [regRole, setRegRole] = useState<UserRole>("USER");
  const [regSystemId, setRegSystemId] = useState("");

  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const navigateForUser = (role: UserRole) => {
    if (role === "USER") {
      navigate("/my-activity", { replace: true });
      return;
    }
    const target = from && !from.startsWith("/my-") ? from : "/";
    navigate(target, { replace: true });
  };

  const handleLoginSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const signedIn = await login(
        username.trim(),
        password,
        loginRole === "AUTO" ? undefined : loginRole,
      );
      navigateForUser(signedIn.role);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError("Unable to reach SOC Sentinel backend.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleRegisterSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    if (regPassword !== regConfirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    setSubmitting(true);
    try {
      const created = await register({
        username: regUsername.trim(),
        email: regEmail.trim(),
        password: regPassword,
        first_name: regFirstName.trim() || undefined,
        last_name: regLastName.trim() || undefined,
        role: regRole,
        system_id: regRole === "USER" ? regSystemId.trim() || undefined : undefined,
      });
      navigateForUser(created.role);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(err.message);
      } else {
        setError("Unable to reach SOC Sentinel backend.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  const fillDemo = (demoUser: string, demoPass: string, role: UserRole) => {
    setMode("login");
    setUsername(demoUser);
    setPassword(demoPass);
    setLoginRole(role);
    setError(null);
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#070708] px-4 py-8">
      <div className="w-full max-w-lg rounded-3xl border border-white/[0.06] bg-[#141416] p-8 shadow-2xl">
        <div className="mb-6 flex items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="flex h-11 w-11 items-center justify-center rounded-full bg-emerald-500/20 text-emerald-400">
              <ShieldAlert className="h-6 w-6" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-white">SOC</h1>
              <p className="text-xs text-zinc-400">Real-Time Security Operations Command Center</p>
            </div>
          </div>
          <button
            type="button"
            onClick={toggleTheme}
            title={theme === "dark" ? "Switch to Light Mode" : "Switch to Dark Mode"}
            aria-label="Toggle Light/Dark Mode"
            className="flex h-9 w-9 items-center justify-center rounded-full border border-white/[0.12] bg-[#1c1c1f] text-zinc-300 transition hover:border-white/25"
          >
            {theme === "dark" ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
        </div>

        {/* Mode Switcher */}
        <div className="mb-5 grid grid-cols-2 rounded-full border border-white/[0.06] bg-[#1c1c1f] p-1 text-xs font-semibold">
          <button
            type="button"
            onClick={() => {
              setMode("login");
              setError(null);
            }}
            className={`flex items-center justify-center gap-1.5 rounded-full py-2 transition ${
              mode === "login"
                ? "bg-emerald-400 text-zinc-950"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <UserCheck className="h-3.5 w-3.5" />
            Sign In
          </button>
          <button
            type="button"
            onClick={() => {
              setMode("register");
              setError(null);
            }}
            className={`flex items-center justify-center gap-1.5 rounded-full py-2 transition ${
              mode === "register"
                ? "bg-emerald-400 text-zinc-950"
                : "text-zinc-400 hover:text-zinc-200"
            }`}
          >
            <UserPlus className="h-3.5 w-3.5" />
            Register
          </button>
        </div>

        {error && (
          <div className="mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300">
            {error}
          </div>
        )}

        {mode === "login" ? (
          <>
            <form onSubmit={handleLoginSubmit} className="space-y-4">
              <div>
                <label className="mb-1.5 block text-xs font-medium text-zinc-300">
                  Sign In As Role
                </label>
                <div className="grid grid-cols-4 gap-1.5 text-xs">
                  {(["AUTO", "USER", "ANALYST", "ADMIN"] as LoginRoleFilter[]).map((r) => (
                    <button
                      key={r}
                      type="button"
                      onClick={() => setLoginRole(r)}
                      className={`rounded-lg border px-2 py-1.5 font-medium transition ${
                        loginRole === r
                          ? "border-emerald-500/50 bg-emerald-500/20 text-emerald-300"
                          : "border-white/[0.12] bg-[#1c1c1f] text-zinc-400 hover:text-zinc-200"
                      }`}
                    >
                      {r === "AUTO" ? "Auto" : r}
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <label
                  htmlFor="username"
                  className="mb-1.5 block text-xs font-medium text-zinc-300"
                >
                  Username or Email
                </label>
                <input
                  id="username"
                  type="text"
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="admin, analyst1, or user1"
                  className="w-full rounded-lg border border-white/[0.12] bg-[#1c1c1f] px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-500 focus:border-emerald-500 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="password"
                  className="mb-1.5 block text-xs font-medium text-zinc-300"
                >
                  Password
                </label>
                <input
                  id="password"
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full rounded-lg border border-white/[0.12] bg-[#1c1c1f] px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-500 focus:border-emerald-500 focus:outline-none"
                />
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="w-full rounded-lg bg-emerald-400 px-4 py-2.5 text-sm font-semibold text-zinc-950 transition hover:bg-emerald-300 disabled:opacity-50"
              >
                {submitting ? "Authenticating..." : "Sign In to SOC Sentinel"}
              </button>
            </form>

            <div className="mt-6 border-t border-white/[0.10] pt-4">
              <div className="mb-2 text-xs font-medium text-zinc-400">
                Demo Seeded Credentials
              </div>
              <div className="grid grid-cols-3 gap-2">
                <button
                  type="button"
                  onClick={() => fillDemo("admin", "Admin@12345", "ADMIN")}
                  className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
                >
                  Fill Admin
                </button>
                <button
                  type="button"
                  onClick={() => fillDemo("analyst1", "Analyst@12345", "ANALYST")}
                  className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
                >
                  Fill Analyst
                </button>
                <button
                  type="button"
                  onClick={() => fillDemo("user1", "User@12345", "USER")}
                  className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
                >
                  Fill User
                </button>
              </div>
            </div>
          </>
        ) : (
          <form onSubmit={handleRegisterSubmit} className="space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-medium text-zinc-300">
                Select Account Role
              </label>
              <div className="grid grid-cols-3 gap-2">
                {ROLE_OPTIONS.map((opt) => (
                  <button
                    key={opt.value}
                    type="button"
                    onClick={() => setRegRole(opt.value)}
                    className={`rounded-xl border p-2.5 text-left transition ${
                      regRole === opt.value
                        ? opt.accent
                        : "border-white/[0.12] bg-[#1c1c1f] text-zinc-300 hover:border-white/25"
                    }`}
                  >
                    <div className="flex items-center justify-between text-xs font-semibold">
                      <span>{opt.label}</span>
                      {regRole === opt.value && <ShieldCheck className="h-3.5 w-3.5" />}
                    </div>
                    <div className="mt-1 text-[10px] leading-tight opacity-80">{opt.desc}</div>
                  </button>
                ))}
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-300">Username *</label>
                <input
                  type="text"
                  required
                  value={regUsername}
                  onChange={(e) => setRegUsername(e.target.value)}
                  placeholder="e.g. rohan_s"
                  className="w-full rounded-lg border border-white/[0.12] bg-[#1c1c1f] px-3 py-2 text-xs text-zinc-100 placeholder-zinc-500 focus:border-emerald-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-300">Email *</label>
                <input
                  type="email"
                  required
                  value={regEmail}
                  onChange={(e) => setRegEmail(e.target.value)}
                  placeholder="rohan@company.local"
                  className="w-full rounded-lg border border-white/[0.12] bg-[#1c1c1f] px-3 py-2 text-xs text-zinc-100 placeholder-zinc-500 focus:border-emerald-500 focus:outline-none"
                />
              </div>
            </div>

            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-300">First Name</label>
                <input
                  type="text"
                  value={regFirstName}
                  onChange={(e) => setRegFirstName(e.target.value)}
                  placeholder="Optional"
                  className="w-full rounded-lg border border-white/[0.12] bg-[#1c1c1f] px-3 py-2 text-xs text-zinc-100 placeholder-zinc-500 focus:border-emerald-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-300">Last Name</label>
                <input
                  type="text"
                  value={regLastName}
                  onChange={(e) => setRegLastName(e.target.value)}
                  placeholder="Optional"
                  className="w-full rounded-lg border border-white/[0.12] bg-[#1c1c1f] px-3 py-2 text-xs text-zinc-100 placeholder-zinc-500 focus:border-emerald-500 focus:outline-none"
                />
              </div>
            </div>

            {regRole === "USER" && (
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-300">
                  System / Host ID
                </label>
                <input
                  type="text"
                  value={regSystemId}
                  onChange={(e) => setRegSystemId(e.target.value)}
                  placeholder={
                    regUsername.trim()
                      ? `Defaults to sys-${regUsername.trim().toLowerCase()}`
                      : "e.g. sys-rohan or WS-ROHAN-01"
                  }
                  className="w-full rounded-lg border border-white/[0.12] bg-[#1c1c1f] px-3 py-2 font-mono text-xs text-zinc-100 placeholder-zinc-500 focus:border-emerald-500 focus:outline-none"
                />
                <p className="mt-1 text-[11px] text-zinc-500">
                  Logs captured from this system ID will appear in your personal security portal.
                </p>
              </div>
            )}

            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-300">
                  Password (min 8 chars) *
                </label>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={regPassword}
                  onChange={(e) => setRegPassword(e.target.value)}
                  placeholder="••••••••"
                  className="w-full rounded-lg border border-white/[0.12] bg-[#1c1c1f] px-3 py-2 text-xs text-zinc-100 placeholder-zinc-500 focus:border-emerald-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-medium text-zinc-300">
                  Confirm Password *
                </label>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={regConfirmPassword}
                  onChange={(e) => setRegConfirmPassword(e.target.value)}
                  placeholder="••••••••"
                  className="w-full rounded-lg border border-white/[0.12] bg-[#1c1c1f] px-3 py-2 text-xs text-zinc-100 placeholder-zinc-500 focus:border-emerald-500 focus:outline-none"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-lg bg-emerald-400 px-4 py-2.5 text-sm font-semibold text-zinc-950 transition hover:bg-emerald-300 disabled:opacity-50"
            >
              {submitting ? "Creating Account..." : `Create ${regRole} Account`}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
