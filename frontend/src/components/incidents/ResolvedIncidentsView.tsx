import { Fragment, useCallback, useEffect, useState } from "react";
import {
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  History,
  RotateCcw,
} from "lucide-react";
import { Link } from "react-router-dom";

import { api } from "../../services/api";
import { useSOCWebSocket, type WSEnvelope } from "../../services/websocket";
import type { Incident } from "../../types/soc";
import { SeverityBadge } from "../common/SeverityBadge";
import { StatusPill } from "../common/StatusPill";

function formatDuration(seconds?: number | null): string {
  if (seconds === null || seconds === undefined) return "—";
  if (seconds < 60) return `${seconds.toFixed(1)}s`;
  const mins = Math.floor(seconds / 60);
  const rem = Math.round(seconds % 60);
  if (mins < 60) return `${mins}m ${rem}s`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ${mins % 60}m`;
}

function reopenLabel(count: number): string {
  if (count === 0) return "Never reopened";
  if (count === 1) return "Reopened 1 time";
  return `Reopened ${count} times`;
}

export interface ResolvedIncidentsViewProps {
  title: string;
  subtitle: string;
  backTo: string;
  backLabel: string;
  emptyLinkTo: string;
  emptyLinkLabel: string;
  allowStaffActions?: boolean;
  fetchIncidents: (filters: {
    severity?: string;
    attack_type?: string;
    reopened_only?: boolean;
  }) => Promise<{ count: number; results: Incident[] }>;
}

export function ResolvedIncidentsView({
  title,
  subtitle,
  backTo,
  backLabel,
  emptyLinkTo,
  emptyLinkLabel,
  allowStaffActions = false,
  fetchIncidents,
}: ResolvedIncidentsViewProps) {
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [severityFilter, setSeverityFilter] = useState("");
  const [attackTypeFilter, setAttackTypeFilter] = useState("");
  const [reopenedOnly, setReopenedOnly] = useState(false);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [isLoading, setIsLoading] = useState(true);
  const [reopeningId, setReopeningId] = useState<string | null>(null);

  const loadResolved = useCallback(async () => {
    setIsLoading(true);
    try {
      const res = await fetchIncidents({
        severity: severityFilter || undefined,
        attack_type: attackTypeFilter || undefined,
        reopened_only: reopenedOnly || undefined,
      });
      setIncidents(res.results);
    } catch {
      // keep existing
    } finally {
      setIsLoading(false);
    }
  }, [fetchIncidents, severityFilter, attackTypeFilter, reopenedOnly]);

  useEffect(() => {
    loadResolved();
  }, [loadResolved]);

  const handleWsEvent = useCallback(
    (msg: WSEnvelope) => {
      if (msg.event === "incident.updated" || msg.event === "incident.created") {
        loadResolved();
      }
    },
    [loadResolved],
  );

  useSOCWebSocket(handleWsEvent);

  const toggleExpand = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const handleReopen = async (id: string) => {
    if (!allowStaffActions) return;
    setReopeningId(id);
    try {
      await api.updateIncident(id, { status: "IN_PROGRESS" });
      await loadResolved();
    } catch {
      // handled gracefully
    } finally {
      setReopeningId(null);
    }
  };

  const totalResolved = incidents.length;
  const reopenedIncidentsCount = incidents.filter((i) => i.reopen_count > 0).length;
  const totalReopenEvents = incidents.reduce((acc, i) => acc + (i.reopen_count || 0), 0);
  const ttrs = incidents
    .map((i) => i.time_to_resolve_seconds)
    .filter((v): v is number => v !== null && v !== undefined);
  const avgTtr = ttrs.length ? ttrs.reduce((a, b) => a + b, 0) / ttrs.length : null;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2">
            <CheckCircle2 className="h-5 w-5 text-emerald-400" />
            <h1 className="text-xl font-semibold text-white">{title}</h1>
          </div>
          <p className="mt-0.5 text-sm text-zinc-400">{subtitle}</p>
        </div>

        <Link
          to={backTo}
          className="rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-3 py-1.5 text-xs font-medium text-zinc-200 hover:border-white/30"
        >
          {backLabel}
        </Link>
      </div>

      {/* Summary KPIs */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-4">
          <div className="flex items-center justify-between text-xs text-zinc-400">
            <span>Resolved Incidents</span>
            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-emerald-400">{totalResolved}</div>
          <div className="mt-1 text-xs text-zinc-500">Shown in archive</div>
        </div>

        <div className="rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-4">
          <div className="flex items-center justify-between text-xs text-zinc-400">
            <span>Reopened &amp; Re-Resolved</span>
            <RotateCcw className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-emerald-300">{reopenedIncidentsCount}</div>
          <div className="mt-1 text-xs text-zinc-500">Incidents reopened at least once</div>
        </div>

        <div className="rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-4">
          <div className="flex items-center justify-between text-xs text-zinc-400">
            <span>Total Reopen Events</span>
            <History className="h-4 w-4 text-rose-400" />
          </div>
          <div className="mt-2 text-2xl font-bold text-white">{totalReopenEvents}</div>
          <div className="mt-1 text-xs text-zinc-500">Cumulative reopens tracked</div>
        </div>

        <div className="rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-4">
          <div className="flex items-center justify-between text-xs text-zinc-400">
            <span>Avg Time to Resolve</span>
            <Clock className="h-4 w-4 text-zinc-200" />
          </div>
          <div className="mt-2 text-2xl font-bold text-zinc-200">{formatDuration(avgTtr)}</div>
          <div className="mt-1 text-xs text-zinc-500">Detected → Latest resolution</div>
        </div>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3 rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-3 text-xs">
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          className="rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-3 py-1.5 text-zinc-200"
        >
          <option value="">All Severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>

        <select
          value={attackTypeFilter}
          onChange={(e) => setAttackTypeFilter(e.target.value)}
          className="rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-3 py-1.5 text-zinc-200"
        >
          <option value="">All Attack Types</option>
          <option value="BRUTE_FORCE">Brute Force</option>
          <option value="SQLI">SQL Injection</option>
          <option value="XSS">XSS</option>
          <option value="PORT_SCAN">Port Scan</option>
          <option value="ANOMALY_SPIKE">Anomaly Spike</option>
        </select>

        <button
          type="button"
          onClick={() => setReopenedOnly((v) => !v)}
          className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 font-medium transition ${
            reopenedOnly
              ? "border-emerald-500/50 bg-emerald-500/20 text-emerald-300"
              : "border-white/[0.14] bg-[#1c1c1f] text-zinc-300 hover:border-slate-600"
          }`}
        >
          <RotateCcw className="h-3.5 w-3.5" />
          Reopened Only
        </button>
      </div>

      {/* Resolved Incidents Table */}
      <div className="overflow-x-auto rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-white/[0.12] bg-[#1c1c1f] text-zinc-400">
            <tr>
              <th className="px-4 py-3">Incident &amp; System</th>
              <th className="px-4 py-3">Type / Severity</th>
              <th className="px-4 py-3">Reopen &amp; Cycle Tracking</th>
              <th className="px-4 py-3">Resolved By &amp; Timing</th>
              <th className="px-4 py-3">Resolution Notes</th>
              <th className="px-4 py-3 text-right">Tracking</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-white/[0.07]">
            {incidents.map((inc) => {
              const isExpanded = Boolean(expandedIds[inc.id]);
              const logs = inc.audit_logs || [];
              return (
                <Fragment key={inc.id}>
                  <tr className="align-top hover:bg-white/[0.03]">
                    <td className="px-4 py-3">
                      {allowStaffActions ? (
                        <Link
                          to={`/incidents/${inc.id}`}
                          className="font-medium text-white hover:text-zinc-200"
                        >
                          {inc.title}
                        </Link>
                      ) : (
                        <div className="font-medium text-white">{inc.title}</div>
                      )}
                      <div className="mt-1 flex flex-wrap items-center gap-2 text-[11px] text-zinc-400">
                        <span className="font-mono">{inc.source_ip || "Cluster"}</span>
                        {inc.system_id && (
                          <span className="rounded bg-[#27272a] px-1.5 py-0.5 font-mono text-emerald-300">
                            {inc.system_id}
                          </span>
                        )}
                        <span>{inc.event_count} events</span>
                      </div>
                    </td>

                    <td className="px-4 py-3">
                      <div className="font-medium text-zinc-200">{inc.attack_type}</div>
                      <div className="mt-1 flex items-center gap-1.5">
                        <SeverityBadge severity={inc.severity} />
                        <StatusPill status={inc.status} />
                      </div>
                    </td>

                    <td className="px-4 py-3">
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                          inc.reopen_count > 0
                            ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                            : "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
                        }`}
                      >
                        {inc.reopen_count > 0 && <RotateCcw className="h-3 w-3" />}
                        {reopenLabel(inc.reopen_count)}
                      </span>
                      <div className="mt-1 text-[11px] text-zinc-400">
                        Resolved {inc.resolved_count || 1} time
                        {(inc.resolved_count || 1) === 1 ? "" : "s"}
                      </div>
                      {inc.last_reopened_at && (
                        <div className="mt-0.5 text-[10px] text-emerald-300/80">
                          Last reopened: {new Date(inc.last_reopened_at).toLocaleString()}
                          {inc.reopened_by_username ? ` by ${inc.reopened_by_username}` : ""}
                        </div>
                      )}
                    </td>

                    <td className="px-4 py-3 text-[11px] text-zinc-300">
                      <div>
                        <span className="text-zinc-500">Resolved by:</span>{" "}
                        <span className="font-medium text-emerald-300">
                          {inc.resolved_by_username || inc.assigned_to_username || "SOC Staff"}
                        </span>
                      </div>
                      {inc.resolved_at && (
                        <div className="mt-0.5 text-zinc-400">
                          At: {new Date(inc.resolved_at).toLocaleString()}
                        </div>
                      )}
                      <div className="mt-0.5 font-mono text-[10px] text-zinc-500">
                        TTD: {formatDuration(inc.time_to_detect_seconds)} • TTR:{" "}
                        {formatDuration(inc.time_to_resolve_seconds)}
                      </div>
                    </td>

                    <td className="max-w-xs px-4 py-3 text-[11px] text-zinc-300">
                      {inc.resolution_notes ? (
                        <p className="line-clamp-3">{inc.resolution_notes}</p>
                      ) : (
                        <span className="text-zinc-500">No resolution notes recorded</span>
                      )}
                    </td>

                    <td className="px-4 py-3 text-right">
                      <div className="flex flex-col items-end gap-1.5">
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => toggleExpand(inc.id)}
                            className="inline-flex items-center gap-1 rounded border border-white/[0.14] bg-[#1c1c1f] px-2 py-1 text-[11px] text-zinc-300 hover:border-white/30"
                          >
                            <History className="h-3 w-3" />
                            Tracking ({logs.length})
                            {isExpanded ? (
                              <ChevronUp className="h-3 w-3" />
                            ) : (
                              <ChevronDown className="h-3 w-3" />
                            )}
                          </button>
                          {allowStaffActions && (
                            <button
                              type="button"
                              disabled={reopeningId === inc.id}
                              onClick={() => handleReopen(inc.id)}
                              className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/10 px-2 py-1 text-[11px] font-medium text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50"
                            >
                              <RotateCcw className="h-3 w-3" />
                              Reopen
                            </button>
                          )}
                        </div>
                        {allowStaffActions && (
                          <Link
                            to={`/incidents/${inc.id}`}
                            className="text-[11px] text-zinc-200 hover:underline"
                          >
                            Full Detail →
                          </Link>
                        )}
                      </div>
                    </td>
                  </tr>

                  {isExpanded && (
                    <tr className="bg-[#1c1c1f]/60">
                      <td colSpan={6} className="px-6 py-4">
                        <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-xs">
                          <span className="font-semibold text-zinc-200">
                            Complete Lifecycle Tracking ({reopenLabel(inc.reopen_count)}, resolved{" "}
                            {inc.resolved_count || 1}×)
                          </span>
                          <span className="text-[11px] text-zinc-400">
                            Detected: {new Date(inc.detected_at).toLocaleString()}
                            {inc.acknowledged_at
                              ? ` • Acknowledged: ${new Date(inc.acknowledged_at).toLocaleString()}`
                              : ""}
                            {inc.resolved_at
                              ? ` • Latest Resolved: ${new Date(inc.resolved_at).toLocaleString()}`
                              : ""}
                          </span>
                        </div>
                        <div className="space-y-2 border-l-2 border-white/[0.14] pl-4">
                          {logs.map((entry) => {
                            const isReopen = entry.action === "REOPENED";
                            const reopenNum = entry.details?.reopen_count;
                            return (
                              <div key={entry.id} className="text-[11px]">
                                <span
                                  className={`font-semibold ${
                                    isReopen
                                      ? "text-emerald-300"
                                      : entry.details?.to === "RESOLVED"
                                        ? "text-emerald-300"
                                        : "text-zinc-200"
                                  }`}
                                >
                                  {entry.action}
                                  {isReopen && reopenNum ? ` (#${String(reopenNum)})` : ""}
                                </span>{" "}
                                <span className="text-zinc-400">
                                  by {entry.actor_username} at{" "}
                                  {new Date(entry.created_at).toLocaleString()}
                                </span>
                                <span className="ml-2 font-mono text-[10px] text-zinc-500">
                                  {JSON.stringify(entry.details)}
                                </span>
                              </div>
                            );
                          })}
                          {logs.length === 0 && (
                            <div className="text-[11px] text-zinc-500">
                              No audit events recorded.
                            </div>
                          )}
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
            {!isLoading && incidents.length === 0 && (
              <tr>
                <td colSpan={6} className="px-4 py-10 text-center text-zinc-500">
                  No resolved incidents match the current filters.{" "}
                  <Link to={emptyLinkTo} className="text-zinc-200 hover:underline">
                    {emptyLinkLabel}
                  </Link>
                  .
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
