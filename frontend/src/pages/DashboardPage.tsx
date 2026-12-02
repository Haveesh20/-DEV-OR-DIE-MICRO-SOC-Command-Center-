import { CheckCircle2, Database, Server, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";

import { useAuth } from "../app/authContext";
import { api } from "../services/api";
import type { HealthResponse } from "../types/soc";

export function DashboardPage() {
  const { user } = useAuth();
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);

  useEffect(() => {
    api
      .health()
      .then(setHealth)
      .catch(() => setHealthError("Backend unreachable"));
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">SOC Command Overview</h1>
        <p className="mt-1 text-sm text-slate-400">
          Welcome back, <span className="font-medium text-slate-200">{user?.username}</span>. Live
          metrics, trend charts, and geo-mapped threat feeds will populate across Phases 2–5.
        </p>
      </div>

      <div className="grid gap-4 md:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>API Gateway</span>
            <Server className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-3 flex items-center gap-2 text-lg font-semibold text-slate-100">
            <CheckCircle2
              className={`h-5 w-5 ${health?.status === "ok" ? "text-emerald-400" : "text-amber-400"}`}
            />
            <span>{healthError ? healthError : health ? health.status.toUpperCase() : "Checking..."}</span>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Primary Relational DB</span>
            <Database className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-3 text-lg font-semibold text-slate-100">
            {health ? health.database : healthError ? "Disconnected" : "Checking..."}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Active Session Role</span>
            <ShieldCheck className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-3 text-lg font-semibold text-slate-100">{user?.role}</div>
        </div>
      </div>
    </div>
  );
}
