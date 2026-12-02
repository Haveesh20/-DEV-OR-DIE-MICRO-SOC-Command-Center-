import { useCallback, useEffect, useState } from "react";
import { Activity, AlertTriangle, Clock, Globe, ShieldAlert, Users } from "lucide-react";
import { Link } from "react-router-dom";

import { AttackTrendsChart } from "../components/charts/AttackTrendsChart";
import { SeverityDonut } from "../components/charts/SeverityDonut";
import { SeverityBadge } from "../components/common/SeverityBadge";
import { StatusPill } from "../components/common/StatusPill";
import { GeoAttackMap } from "../components/map/GeoAttackMap";
import { api } from "../services/api";
import { useSOCWebSocket, type WSEnvelope } from "../services/websocket";
import type {
  AnalystActivity,
  AnalyticsSummary,
  GeoDistributionPoint,
  Incident,
  TopAttackerIP,
  TrendBucket,
} from "../types/soc";

function formatDuration(seconds: number): string {
  if (!seconds || seconds <= 0) return "—";
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  const mins = Math.floor(seconds / 60);
  const rem = Math.round(seconds % 60);
  return `${mins}m ${rem}s`;
}

export function DashboardPage() {
  const [summary, setSummary] = useState<AnalyticsSummary | null>(null);
  const [trends, setTrends] = useState<TrendBucket[]>([]);
  const [range, setRange] = useState<"1h" | "24h">("1h");
  const [topIps, setTopIps] = useState<TopAttackerIP[]>([]);
  const [geo, setGeo] = useState<GeoDistributionPoint[]>([]);
  const [analysts, setAnalysts] = useState<AnalystActivity[]>([]);
  const [recentIncidents, setRecentIncidents] = useState<Incident[]>([]);

  const loadDashboard = useCallback(async () => {
    try {
      const [sumRes, trendRes, ipRes, geoRes, analystRes, incRes] = await Promise.all([
        api.getAnalyticsSummary(),
        api.getAnalyticsTrends(range),
        api.getTopIPs(6),
        api.getGeoDistribution(),
        api.getAnalystActivity(),
        api.listIncidents({ page: 1 }),
      ]);
      setSummary(sumRes);
      setTrends(trendRes.buckets);
      setTopIps(ipRes.results);
      setGeo(geoRes.locations);
      setAnalysts(analystRes.results);
      setRecentIncidents(incRes.results.slice(0, 5));
    } catch {
      // Keep existing state on transient error
    }
  }, [range]);

  useEffect(() => {
    loadDashboard();
    const timer = window.setInterval(loadDashboard, 15000);
    return () => window.clearInterval(timer);
  }, [loadDashboard]);

  const handleWsEvent = useCallback(
    (msg: WSEnvelope) => {
      if (msg.event === "metrics.tick") {
        setSummary(msg.data as AnalyticsSummary);
      } else if (msg.event === "incident.created" || msg.event === "incident.updated") {
        loadDashboard();
      }
    },
    [loadDashboard],
  );

  useSOCWebSocket(handleWsEvent);

  const kpis = [
    {
      label: "Active Incidents",
      value: summary ? String(summary.active_incidents) : "0",
      sub: summary ? `${summary.open_incidents} open / ${summary.in_progress_incidents} in progress` : "",
      icon: AlertTriangle,
      accent: "text-rose-400",
    },
    {
      label: "Events / Min",
      value: summary ? String(summary.events_per_minute) : "0",
      sub: summary ? `${summary.total_logs.toLocaleString()} total logs` : "",
      icon: Activity,
      accent: "text-cyan-400",
    },
    {
      label: "Mean Time to Detect",
      value: summary ? formatDuration(summary.mttd_seconds) : "—",
      sub: "Rule engine + triage",
      icon: ShieldAlert,
      accent: "text-amber-400",
    },
    {
      label: "Mean Time to Resolve",
      value: summary ? formatDuration(summary.mttr_seconds) : "—",
      sub: summary ? `${summary.resolved_incidents} resolved` : "",
      icon: Clock,
      accent: "text-emerald-400",
    },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">SOC Operations Overview</h1>
          <p className="text-sm text-slate-400">
            Real-time threat intelligence, correlation metrics, and incident response KPIs.
          </p>
        </div>
        <div className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 p-1 text-xs">
          {(["1h", "24h"] as const).map((r) => (
            <button
              key={r}
              type="button"
              onClick={() => setRange(r)}
              className={`rounded-md px-3 py-1 font-medium transition ${
                range === r ? "bg-cyan-500/20 text-cyan-300" : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Last {r}
            </button>
          ))}
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {kpis.map((kpi) => {
          const Icon = kpi.icon;
          return (
            <div
              key={kpi.label}
              className="rounded-xl border border-slate-800 bg-slate-900/60 p-4"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-400">{kpi.label}</span>
                <Icon className={`h-4 w-4 ${kpi.accent}`} />
              </div>
              <div className="mt-2 text-2xl font-bold text-slate-100">{kpi.value}</div>
              <div className="mt-1 text-xs text-slate-500">{kpi.sub}</div>
            </div>
          );
        })}
      </div>

      {/* Trends + Severity Donut */}
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 lg:col-span-2">
          <h2 className="mb-4 text-sm font-semibold text-slate-200">
            Attack Volume Trends ({range})
          </h2>
          <AttackTrendsChart buckets={trends} />
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <h2 className="mb-4 text-sm font-semibold text-slate-200">Incident Severity Split</h2>
          <SeverityDonut
            breakdown={
              summary?.severity_breakdown || { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }
            }
          />
        </div>
      </div>

      {/* Geo Map + Top Attacker IPs */}
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5 lg:col-span-2">
          <div className="mb-3 flex items-center gap-2">
            <Globe className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-slate-200">Geo-Mapped Attack Origins</h2>
          </div>
          <GeoAttackMap locations={geo} />
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <h2 className="mb-3 text-sm font-semibold text-slate-200">Top Attacker IPs</h2>
          <div className="space-y-2.5">
            {topIps.map((ip) => (
              <div
                key={ip.source_ip}
                className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-slate-950/60 px-3 py-2 text-xs"
              >
                <div>
                  <div className="font-mono font-medium text-slate-200">{ip.source_ip}</div>
                  <div className="text-[11px] text-slate-500">
                    {ip.geo?.city || "Unknown"}, {ip.geo?.country_code || "XX"}
                  </div>
                </div>
                <span className="rounded-md bg-rose-500/15 px-2 py-0.5 font-mono font-semibold text-rose-300">
                  {ip.count}
                </span>
              </div>
            ))}
            {topIps.length === 0 && (
              <div className="text-xs text-slate-500">No attacker IPs recorded yet.</div>
            )}
          </div>
        </div>
      </div>

      {/* Recent Incidents + Analyst Activity */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="mb-3 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-200">Recent Incidents</h2>
            <Link to="/incidents" className="text-xs text-cyan-400 hover:underline">
              View all
            </Link>
          </div>
          <div className="space-y-2">
            {recentIncidents.map((inc) => (
              <Link
                key={inc.id}
                to={`/incidents/${inc.id}`}
                className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-slate-950/50 px-3 py-2.5 text-xs transition hover:border-cyan-500/40"
              >
                <div className="min-w-0 pr-3">
                  <div className="truncate font-medium text-slate-200">{inc.title}</div>
                  <div className="text-[11px] text-slate-500">
                    {inc.source_ip || "Cluster"} • {inc.event_count} events
                  </div>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <SeverityBadge severity={inc.severity} />
                  <StatusPill status={inc.status} />
                </div>
              </Link>
            ))}
            {recentIncidents.length === 0 && (
              <div className="text-xs text-slate-500">No incidents triggered yet.</div>
            )}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
          <div className="mb-3 flex items-center gap-2">
            <Users className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-slate-200">Analyst Activity</h2>
          </div>
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="pb-2">Analyst</th>
                <th className="pb-2">Active</th>
                <th className="pb-2">Resolved</th>
                <th className="pb-2">Avg MTTR</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {analysts.map((a) => (
                <tr key={a.id}>
                  <td className="py-2 font-medium text-slate-200">{a.username}</td>
                  <td className="py-2 text-amber-300">{a.in_progress_count}</td>
                  <td className="py-2 text-emerald-300">{a.resolved_count}</td>
                  <td className="py-2 font-mono text-slate-400">
                    {formatDuration(a.avg_mttr_seconds)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
