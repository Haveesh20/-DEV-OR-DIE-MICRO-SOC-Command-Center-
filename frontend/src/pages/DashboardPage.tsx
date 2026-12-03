import { useCallback, useEffect, useState } from "react";
import { ArrowUpRight, Globe, RefreshCw, Sparkles, TrendingUp, Users } from "lucide-react";
import { Link } from "react-router-dom";

import { AttackTrendsChart } from "../components/charts/AttackTrendsChart";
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
  const [refreshing, setRefreshing] = useState(false);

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
      setRecentIncidents(incRes.results.slice(0, 4));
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

  const handleManualRefresh = async () => {
    setRefreshing(true);
    await loadDashboard();
    setRefreshing(false);
  };

  // Threat allocation bars
  const atk = summary?.attack_type_breakdown || {};
  const allocationItems = [
    {
      label: "SQLi",
      count: atk.SQLI || 0,
      barColor: "bg-[#f43f5e] text-white",
    },
    {
      label: "Brute",
      count: atk.BRUTE_FORCE || 0,
      barColor: "bg-[#10b981] text-zinc-950",
    },
    {
      label: "XSS",
      count: atk.XSS || 0,
      barColor: "bg-[#38bdf8] text-zinc-950",
    },
    {
      label: "Scan",
      count: atk.PORT_SCAN || 0,
      barColor: "bg-[#a855f7] text-white",
    },
  ];
  const allocTotal = Math.max(1, allocationItems.reduce((s, a) => s + a.count, 0));

  return (
    <div className="space-y-5">
      {/* TIER 1: Hero Floating Dark Grey Card */}
      <section className="rounded-3xl border border-white/[0.14] bg-[#141416] p-6 shadow-2xl">
        {/* Card Header Row */}
        <div className="flex flex-wrap items-center justify-between gap-4">
          <h1 className="text-lg font-semibold tracking-tight text-white">
            SOC Threat Performance
          </h1>

          {/* Right Action Pills */}
          <div className="flex items-center gap-2">
            <div className="flex rounded-full border border-white/[0.12] bg-[#1c1c1f] p-1 text-xs">
              {(["1h", "24h"] as const).map((r) => (
                <button
                  key={r}
                  type="button"
                  onClick={() => setRange(r)}
                  className={`rounded-full px-3 py-1 font-medium transition ${
                    range === r ? "bg-emerald-400 text-zinc-950" : "text-zinc-400 hover:text-white"
                  }`}
                >
                  {r.toUpperCase()}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={handleManualRefresh}
              title="Refresh metrics"
              className="flex h-9 w-9 items-center justify-center rounded-full border border-white/[0.12] bg-[#1c1c1f] text-zinc-300 transition hover:border-white/25 hover:text-white"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${refreshing ? "animate-spin" : ""}`} />
            </button>
            <Link
              to="/incidents"
              title="Open Incident Queue"
              className="flex h-9 w-9 items-center justify-center rounded-full border border-white/[0.12] bg-[#1c1c1f] text-zinc-300 transition hover:border-white/25 hover:text-white"
            >
              <ArrowUpRight className="h-4 w-4" />
            </Link>
          </div>
        </div>

        {/* Hero 2-Column Content */}
        <div className="mt-6 grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Left: Total Events + 2x2 Sub-Cards */}
          <div className="flex flex-col justify-between lg:col-span-5">
            <div>
              <div className="text-xs font-medium text-zinc-400">Total Attack Logs</div>
              <div className="mt-1.5 flex items-center gap-3">
                <span className="text-4xl font-bold tracking-tight text-white">
                  {summary ? summary.total_logs.toLocaleString() : "0"}
                </span>
                <span className="inline-flex items-center gap-1 rounded-full bg-emerald-400/20 px-2.5 py-0.5 text-xs font-semibold text-emerald-300">
                  <TrendingUp className="h-3 w-3" />
                  {summary ? `${summary.events_per_minute}/min` : "0/min"}
                </span>
              </div>
            </div>

            <div className="mt-6 grid grid-cols-2 gap-3">
              <div className="rounded-2xl border border-white/[0.05] bg-[#1c1c1f] p-4">
                <div className="flex items-center gap-2 text-xs text-zinc-400">
                  <span className="h-3 w-0.5 rounded-full bg-[#f43f5e]" />
                  Active Incidents
                </div>
                <div className="mt-2 text-2xl font-bold text-white">
                  {summary ? summary.active_incidents : 0}
                </div>
                <div className="mt-0.5 text-[11px] text-zinc-500">
                  {summary ? `${summary.open_incidents} open` : "0 open"}
                </div>
              </div>

              <div className="rounded-2xl border border-white/[0.05] bg-[#1c1c1f] p-4">
                <div className="flex items-center gap-2 text-xs text-zinc-400">
                  <span className="h-3 w-0.5 rounded-full bg-emerald-400" />
                  Resolved
                </div>
                <div className="mt-2 text-2xl font-bold text-white">
                  {summary ? summary.resolved_incidents : 0}
                </div>
                <div className="mt-0.5 text-[11px] text-zinc-500">
                  {summary ? `${summary.in_progress_incidents} in progress` : "0 in progress"}
                </div>
              </div>

              <div className="rounded-2xl border border-white/[0.05] bg-[#1c1c1f] p-4">
                <div className="flex items-center gap-2 text-xs text-zinc-400">
                  <span className="h-3 w-0.5 rounded-full bg-emerald-400" />
                  Mean Time to Detect
                </div>
                <div className="mt-2 text-2xl font-bold text-white">
                  {summary ? formatDuration(summary.mttd_seconds) : "—"}
                </div>
                <div className="mt-0.5 text-[11px] text-zinc-500">Automated correlation</div>
              </div>

              <div className="rounded-2xl border border-white/[0.05] bg-[#1c1c1f] p-4">
                <div className="flex items-center gap-2 text-xs text-zinc-400">
                  <span className="h-3 w-0.5 rounded-full bg-sky-400" />
                  Mean Time to Resolve
                </div>
                <div className="mt-2 text-2xl font-bold text-white">
                  {summary ? formatDuration(summary.mttr_seconds) : "—"}
                </div>
                <div className="mt-0.5 text-[11px] text-zinc-500">Analyst response</div>
              </div>
            </div>
          </div>

          {/* Right: Dark Grey 4-Line Attack Volume Trends Card */}
          <div className="flex flex-col justify-between rounded-2xl border border-white/[0.05] bg-[#1c1c1f] p-5 lg:col-span-7">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-white">
                Attack Volume Trends ({range})
              </h2>
              <span className="rounded-full border border-white/[0.07] bg-[#141416] px-3 py-0.5 text-[11px] font-medium text-zinc-300">
                {summary ? `${summary.events_per_minute} events/min` : "0 events/min"}
              </span>
            </div>
            <AttackTrendsChart buckets={trends} />
          </div>
        </div>
      </section>

      {/* TIER 2: Top Attackers Watchlist Strip */}
      <section className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-white/[0.14] bg-[#141416] px-5 py-3.5 shadow-lg">
        <span className="text-xs font-semibold uppercase tracking-wider text-zinc-400">
          Top Attackers
        </span>

        <div className="flex flex-1 flex-wrap items-center justify-around gap-4">
          {topIps.slice(0, 4).map((ip, idx) => {
            const badgeColors = [
              "bg-emerald-400 text-zinc-950",
              "bg-[#f43f5e] text-white",
              "bg-[#10b981] text-zinc-950",
              "bg-[#38bdf8] text-zinc-950",
            ];
            return (
              <div key={ip.source_ip} className="flex items-center gap-3">
                <div
                  className={`flex h-9 w-9 items-center justify-center rounded-full text-xs font-bold ${
                    badgeColors[idx % badgeColors.length]
                  }`}
                >
                  {ip.geo?.country_code || "IP"}
                </div>
                <div>
                  <div className="font-mono text-xs font-semibold text-white">{ip.source_ip}</div>
                  <div className="text-[11px] text-zinc-400">
                    {ip.geo?.city || "Unknown"} •{" "}
                    <span className="font-semibold text-rose-400">{ip.count} hits</span>
                  </div>
                </div>
              </div>
            );
          })}
          {topIps.length === 0 && (
            <span className="text-xs text-zinc-500">Waiting for attacker IP telemetry...</span>
          )}
        </div>

        <Link
          to="/logs"
          title="View Live Logs"
          className="flex h-8 w-8 items-center justify-center rounded-full border border-white/[0.08] bg-[#1c1c1f] text-zinc-300 transition hover:text-white"
        >
          <ArrowUpRight className="h-4 w-4" />
        </Link>
      </section>

      {/* TIER 3: 2-Column Bento (Threat Allocation + Active SOC Insights) */}
      <section className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        {/* Threat Allocation Vertical Bars */}
        <div className="rounded-3xl border border-white/[0.14] bg-[#141416] p-5 shadow-xl lg:col-span-5">
          <div className="mb-4 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Threat Allocation</h2>
            <span className="rounded-full border border-white/[0.10] bg-[#1c1c1f] px-3 py-1 text-[11px] text-zinc-400">
              By Attack Type
            </span>
          </div>

          <div className="grid grid-cols-4 gap-3">
            {allocationItems.map((item) => {
              const pct = Math.round((item.count / allocTotal) * 100);
              const heightPct = Math.max(18, pct);
              return (
                <div key={item.label} className="flex flex-col items-center">
                  <div className="flex h-40 w-full items-end overflow-hidden rounded-2xl border border-white/[0.05] bg-[#1c1c1f] p-1">
                    <div
                      className={`flex w-full flex-col justify-between rounded-xl p-2.5 transition-all ${item.barColor}`}
                      style={{ height: `${heightPct}%` }}
                    >
                      <span className="text-xs font-bold">{pct}%</span>
                    </div>
                  </div>
                  <span className="mt-2 text-xs text-zinc-400">
                    {item.label} ({item.count})
                  </span>
                </div>
              );
            })}
          </div>
        </div>

        {/* Recent Incidents & Insights */}
        <div className="flex flex-col justify-between rounded-3xl border border-white/[0.14] bg-[#141416] p-5 shadow-xl lg:col-span-7">
          <div className="mb-3 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-emerald-400" />
              <h2 className="text-sm font-semibold text-white">Active SOC Insights & Incidents</h2>
            </div>
            <Link to="/incidents" className="text-xs text-zinc-400 hover:text-white">
              View all
            </Link>
          </div>

          <div className="space-y-2.5">
            {recentIncidents.map((inc) => (
              <Link
                key={inc.id}
                to={`/incidents/${inc.id}`}
                className="flex items-center justify-between rounded-2xl border border-white/[0.05] bg-[#1c1c1f] px-4 py-3 text-xs transition hover:border-white/20"
              >
                <div className="min-w-0 pr-3">
                  <div className="truncate font-medium text-zinc-100">{inc.title}</div>
                  <div className="text-[11px] text-zinc-500">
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
              <div className="rounded-2xl border border-white/[0.05] bg-[#1c1c1f] p-4 text-xs text-zinc-500">
                No active incidents triggered yet.
              </div>
            )}
          </div>
        </div>
      </section>

      {/* TIER 4: Geo-Mapped Attack Origins + Analyst Activity */}
      <section className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="rounded-3xl border border-white/[0.14] bg-[#141416] p-5 shadow-xl lg:col-span-7">
          <div className="mb-3 flex items-center gap-2">
            <Globe className="h-4 w-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-white">Geo-Mapped Attack Origins</h2>
          </div>
          <GeoAttackMap locations={geo} />
        </div>

        <div className="rounded-3xl border border-white/[0.14] bg-[#141416] p-5 shadow-xl lg:col-span-5">
          <div className="mb-3 flex items-center gap-2">
            <Users className="h-4 w-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-white">Analyst Activity</h2>
          </div>
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/[0.06] text-zinc-400">
              <tr>
                <th className="pb-2">Analyst</th>
                <th className="pb-2">Active</th>
                <th className="pb-2">Resolved</th>
                <th className="pb-2">Avg MTTR</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.05]">
              {analysts.map((a) => (
                <tr key={a.id}>
                  <td className="py-2.5 font-medium text-zinc-200">{a.username}</td>
                  <td className="py-2.5 text-emerald-300">{a.in_progress_count}</td>
                  <td className="py-2.5 text-emerald-300">{a.resolved_count}</td>
                  <td className="py-2.5 font-mono text-zinc-400">
                    {formatDuration(a.avg_mttr_seconds)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
