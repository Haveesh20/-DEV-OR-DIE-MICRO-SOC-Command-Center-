import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Monitor,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldCheck,
} from "lucide-react";
import { Link } from "react-router-dom";

import { useAuth } from "../app/authContext";
import { UserChatbotPanel } from "../components/chat/UserChatbotPanel";
import { SeverityBadge } from "../components/common/SeverityBadge";
import { StatusPill } from "../components/common/StatusPill";
import { api } from "../services/api";
import { useSOCWebSocket, type WSEnvelope } from "../services/websocket";
import type { LogCondition, UserActivitySummary, UserAttackLog } from "../types/soc";

const CONDITION_BADGE: Record<LogCondition, { style: string; label: string }> = {
  MONITORED: {
    style: "border-slate-600/50 bg-slate-800/70 text-slate-300",
    label: "Monitored",
  },
  OPEN: {
    style: "border-rose-500/40 bg-rose-500/15 text-rose-300",
    label: "Flagged (Open)",
  },
  IN_PROGRESS: {
    style: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
    label: "Under Investigation",
  },
  RESOLVED: {
    style: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
    label: "Solved / Resolved",
  },
};

export function UserActivityPage() {
  const { user } = useAuth();
  const [summary, setSummary] = useState<UserActivitySummary | null>(null);
  const [logs, setLogs] = useState<UserAttackLog[]>([]);
  const [totalCount, setTotalCount] = useState(0);
  const [page, setPage] = useState(1);
  const [attackType, setAttackType] = useState("");
  const [severity, setSeverity] = useState("");
  const [conditionFilter, setConditionFilter] = useState("");
  const [search, setSearch] = useState("");
  const [isLoading, setIsLoading] = useState(true);
  const [simulating, setSimulating] = useState(false);

  const loadData = useCallback(async () => {
    setIsLoading(true);
    try {
      const [sumRes, logsRes] = await Promise.all([
        api.getMySummary(),
        api.getMyLogs({
          page,
          page_size: 20,
          attack_type: attackType || undefined,
          severity: severity || undefined,
          condition: conditionFilter || undefined,
          q: search || undefined,
        }),
      ]);
      setSummary(sumRes);
      setLogs(logsRes.results);
      setTotalCount(logsRes.count);
    } catch {
      // keep existing state
    } finally {
      setIsLoading(false);
    }
  }, [page, attackType, severity, conditionFilter, search]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleWsEvent = useCallback(
    (msg: WSEnvelope) => {
      if (
        msg.event === "log.new" ||
        msg.event === "incident.created" ||
        msg.event === "incident.updated"
      ) {
        loadData();
      }
    },
    [loadData],
  );

  useSOCWebSocket(handleWsEvent);

  const handleSimulateSystemCheck = async () => {
    setSimulating(true);
    try {
      await api.simulateMyActivity();
      await loadData();
    } catch {
      // ignore
    } finally {
      setSimulating(false);
    }
  };

  const systemId = summary?.system_id || user?.system_id || `sys-${user?.username || "me"}`;
  const incStats = summary?.incidents || {
    total: 0,
    open: 0,
    in_progress: 0,
    resolved: 0,
    active: 0,
    solved_percentage: 0,
    has_incidents: false,
  };
  const totalPages = Math.max(1, Math.ceil(totalCount / 20));

  const overallCondition =
    incStats.open > 0
      ? { text: "Attention Needed", color: "text-rose-400" }
      : incStats.in_progress > 0
        ? { text: "Under Investigation", color: "text-emerald-400" }
        : incStats.total > 0
          ? { text: "All Solved", color: "text-emerald-400" }
          : { text: "Clear / Monitored", color: "text-cyan-400" };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h1 className="text-xl font-semibold text-slate-100">My System Security Activity</h1>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-xs text-emerald-300">
              <Monitor className="h-3 w-3" />
              {systemId}
            </span>
          </div>
          <p className="mt-0.5 text-sm text-slate-400">
            Logs captured strictly from your system, their live investigation condition, and
            resolution status.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Link
            to="/my-resolved"
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
          >
            <CheckCircle2 className="h-3.5 w-3.5" />
            Resolved Incidents ({incStats.resolved}) →
          </Link>
          <button
            type="button"
            onClick={loadData}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:border-cyan-500/40"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
          <button
            type="button"
            disabled={simulating}
            onClick={handleSimulateSystemCheck}
            className="inline-flex items-center gap-1.5 rounded-lg bg-cyan-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-50"
          >
            <Activity className="h-3.5 w-3.5" />
            {simulating ? "Capturing Telemetry..." : "Simulate System Activity"}
          </button>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>My Captured Logs</span>
            <Activity className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-100">{summary?.total_logs ?? 0}</div>
          <div className="mt-1 text-xs text-slate-500">
            {summary?.escalated_logs ?? 0} escalated / {summary?.monitored_logs ?? 0} monitored
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Active Incidents</span>
            <AlertTriangle className="h-4 w-4 text-rose-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-slate-100">{incStats.active}</div>
          <div className="mt-1 text-xs text-slate-500">
            {incStats.open} open / {incStats.in_progress} in progress
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Solved Progress</span>
            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-emerald-400">
            {incStats.total > 0 ? `${incStats.solved_percentage}%` : "—"}
          </div>
          <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
            <div
              className="h-full rounded-full bg-emerald-500 transition-all"
              style={{ width: `${incStats.total > 0 ? incStats.solved_percentage : 0}%` }}
            />
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {incStats.resolved} of {incStats.total} incident(s) solved
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Current Condition</span>
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
          </div>
          <div className={`mt-2 text-lg font-bold ${overallCondition.color}`}>
            {overallCondition.text}
          </div>
          <div className="mt-1 text-xs text-slate-500">System: {systemId}</div>
        </div>
      </div>

      {/* Main Split: Logs & Incidents (left) + Chatbot (right) */}
      <div className="grid gap-6 xl:grid-cols-12">
        <div className="space-y-6 xl:col-span-7">
          {/* Filters */}
          <div className="flex flex-wrap items-center gap-2.5 rounded-xl border border-slate-800 bg-slate-900/60 p-3">
            <div className="relative min-w-[180px] flex-1">
              <Search className="absolute left-3 top-2.5 h-3.5 w-3.5 text-slate-500" />
              <input
                type="text"
                value={search}
                onChange={(e) => {
                  setPage(1);
                  setSearch(e.target.value);
                }}
                placeholder="Search IP, endpoint, payload..."
                className="w-full rounded-lg border border-slate-700 bg-slate-950 py-1.5 pl-8 pr-3 text-xs text-slate-100 outline-none focus:border-cyan-500"
              />
            </div>

            <select
              value={conditionFilter}
              onChange={(e) => {
                setPage(1);
                setConditionFilter(e.target.value);
              }}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="">All Conditions</option>
              <option value="OPEN">Open</option>
              <option value="IN_PROGRESS">In Progress</option>
              <option value="RESOLVED">Solved / Resolved</option>
              <option value="MONITORED">Monitored Only</option>
            </select>

            <select
              value={attackType}
              onChange={(e) => {
                setPage(1);
                setAttackType(e.target.value);
              }}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="">All Types</option>
              <option value="BRUTE_FORCE">Brute Force</option>
              <option value="SQLI">SQL Injection</option>
              <option value="XSS">XSS</option>
              <option value="PORT_SCAN">Port Scan</option>
            </select>

            <select
              value={severity}
              onChange={(e) => {
                setPage(1);
                setSeverity(e.target.value);
              }}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
            >
              <option value="">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
          </div>

          {/* My System Logs Table */}
          <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/60">
            <div className="border-b border-slate-800 px-4 py-3 text-sm font-semibold text-slate-200">
              Captured Logs from My System ({totalCount})
            </div>
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 bg-slate-900 text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Time</th>
                  <th className="px-4 py-2.5">Attacker IP</th>
                  <th className="px-4 py-2.5">Type</th>
                  <th className="px-4 py-2.5">Severity</th>
                  <th className="px-4 py-2.5">Target / Payload</th>
                  <th className="px-4 py-2.5">Condition</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {logs.map((log) => {
                  const badge = CONDITION_BADGE[log.condition] || CONDITION_BADGE.MONITORED;
                  return (
                    <tr key={log.id || log.event_id} className="hover:bg-slate-800/30">
                      <td className="whitespace-nowrap px-4 py-2.5 font-mono text-slate-400">
                        {new Date(log.timestamp).toLocaleTimeString()}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 font-mono text-slate-200">
                        {log.source_ip}
                        {log.geo?.country_code && (
                          <span className="ml-1 text-[10px] text-slate-500">
                            [{log.geo.country_code}]
                          </span>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 font-medium text-cyan-300">
                        {log.attack_type}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5">
                        <SeverityBadge severity={log.severity} />
                      </td>
                      <td className="max-w-[200px] px-4 py-2.5">
                        <div className="truncate font-mono text-slate-300">
                          {log.http_method} {log.target_endpoint}
                        </div>
                        <div className="truncate font-mono text-[11px] text-slate-500">
                          {log.payload_snippet}
                        </div>
                      </td>
                      <td className="px-4 py-2.5">
                        <span
                          className={`inline-flex rounded-full border px-2 py-0.5 text-[11px] font-medium ${badge.style}`}
                        >
                          {badge.label}
                        </span>
                        {log.assigned_analyst && (
                          <div className="mt-0.5 text-[10px] text-slate-500">
                            Analyst: {log.assigned_analyst}
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
                {!isLoading && logs.length === 0 && (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                      No logs captured for system <span className="font-mono">{systemId}</span> yet.
                      Click <strong>Simulate System Activity</strong> above to test detection.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          {totalPages > 1 && (
            <div className="flex items-center justify-between text-xs text-slate-400">
              <span>
                Page {page} of {totalPages}
              </span>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 disabled:opacity-40"
                >
                  Previous
                </button>
                <button
                  type="button"
                  disabled={page >= totalPages}
                  onClick={() => setPage((p) => p + 1)}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            </div>
          )}

          {/* Escalated Incidents on My System */}
          {summary && summary.latest_incidents.length > 0 && (
            <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-5">
              <h2 className="mb-3 text-sm font-semibold text-slate-200">
                Incident Resolution Tracker ({summary.latest_incidents.length})
              </h2>
              <div className="space-y-3">
                {summary.latest_incidents.map((inc) => (
                  <div
                    key={inc.id}
                    className="rounded-lg border border-slate-800 bg-slate-950/60 p-3.5 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="font-medium text-slate-100">{inc.title}</div>
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={inc.severity} />
                        <StatusPill status={inc.status} />
                      </div>
                    </div>
                    <div className="mt-1.5 flex flex-wrap items-center gap-3 text-[11px] text-slate-400">
                      <span>Events: {inc.event_count}</span>
                      <span>
                        Analyst: {inc.assigned_to_username || "Awaiting SOC triage"}
                      </span>
                      <span>Detected: {new Date(inc.detected_at).toLocaleString()}</span>
                      {(inc.reopen_count || 0) > 0 && (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold text-emerald-300">
                          <RotateCcw className="h-2.5 w-2.5" />
                          Reopened {inc.reopen_count}×
                        </span>
                      )}
                    </div>
                    {inc.resolution_notes && (
                      <div className="mt-2 rounded border border-emerald-500/20 bg-emerald-500/5 px-2.5 py-1.5 text-[11px] text-emerald-300">
                        Resolution: {inc.resolution_notes}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Chatbot Column */}
        <div className="xl:col-span-5">
          <UserChatbotPanel
            username={user?.username || "user"}
            systemId={systemId}
          />
        </div>
      </div>
    </div>
  );
}
