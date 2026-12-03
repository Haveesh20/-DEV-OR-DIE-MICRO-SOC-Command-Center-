import { useCallback, useEffect, useState } from "react";
import { CheckCircle2, RotateCcw, UserCheck } from "lucide-react";
import { Link } from "react-router-dom";

import { useAuth } from "../app/authContext";
import { SeverityBadge } from "../components/common/SeverityBadge";
import { StatusPill } from "../components/common/StatusPill";
import { api } from "../services/api";
import { useSOCWebSocket, type WSEnvelope } from "../services/websocket";
import type { Incident, IncidentStatus } from "../types/soc";

const STATUS_TABS: { value: "" | IncidentStatus; label: string }[] = [
  { value: "", label: "All Active" },
  { value: "OPEN", label: "Open" },
  { value: "IN_PROGRESS", label: "In Progress" },
];

export function IncidentsPage() {
  const { user } = useAuth();
  const [incidents, setIncidents] = useState<Incident[]>([]);
  const [statusFilter, setStatusFilter] = useState<"" | IncidentStatus>("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [isLoading, setIsLoading] = useState(true);

  const loadIncidents = useCallback(async () => {
    setIsLoading(true);
    try {
      const res = await api.listIncidents({
        status: statusFilter || undefined,
        exclude_status: statusFilter ? undefined : "RESOLVED",
        severity: severityFilter || undefined,
      });
      setIncidents(res.results);
    } catch {
      // keep existing
    } finally {
      setIsLoading(false);
    }
  }, [statusFilter, severityFilter]);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents]);

  const handleWsEvent = useCallback(
    (msg: WSEnvelope) => {
      if (msg.event === "incident.created" || msg.event === "incident.updated") {
        loadIncidents();
      }
    },
    [loadIncidents],
  );

  useSOCWebSocket(handleWsEvent);

  const handleClaim = async (incidentId: string) => {
    if (!user) return;
    try {
      await api.updateIncident(incidentId, {
        assigned_to: user.id,
        status: "IN_PROGRESS",
      });
      loadIncidents();
    } catch {
      // handled gracefully
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-white">Active Incident Queue</h1>
          <p className="text-sm text-zinc-400">
            Triage active incidents through Open → In Progress. Resolved incidents move to the
            Resolved Archive.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <Link
            to="/incidents/resolved"
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
          >
            <CheckCircle2 className="h-3.5 w-3.5" />
            Resolved Incidents →
          </Link>
          <div className="flex rounded-full border border-white/[0.14] bg-[#141416] p-1 text-xs">
            {STATUS_TABS.map((tab) => (
              <button
                key={tab.label}
                type="button"
                onClick={() => setStatusFilter(tab.value)}
                className={`rounded-md px-3 py-1 font-medium transition ${
                  statusFilter === tab.value
                    ? "bg-emerald-400 text-zinc-950"
                    : "text-zinc-400 hover:text-zinc-200"
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-3 py-1.5 text-xs text-zinc-200"
          >
            <option value="">All Severities</option>
            <option value="CRITICAL">Critical</option>
            <option value="HIGH">High</option>
            <option value="MEDIUM">Medium</option>
            <option value="LOW">Low</option>
          </select>
        </div>
      </div>

      <div className="overflow-x-auto rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-white/[0.12] bg-[#1c1c1f] text-zinc-400">
            <tr>
              <th className="px-4 py-3">Incident</th>
              <th className="px-4 py-3">Type</th>
              <th className="px-4 py-3">Severity</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Source IP</th>
              <th className="px-4 py-3">Events</th>
              <th className="px-4 py-3">Assignee</th>
              <th className="px-4 py-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-white/[0.07]">
            {incidents.map((inc) => (
              <tr key={inc.id} className="hover:bg-white/[0.03]">
                <td className="px-4 py-3">
                  <Link
                    to={`/incidents/${inc.id}`}
                    className="font-medium text-white hover:text-zinc-200"
                  >
                    {inc.title}
                  </Link>
                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-zinc-500">
                    <span>{new Date(inc.detected_at).toLocaleString()}</span>
                    {inc.reopen_count > 0 && (
                      <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 text-[10px] font-semibold text-emerald-300">
                        <RotateCcw className="h-2.5 w-2.5" />
                        Reopened {inc.reopen_count}×
                      </span>
                    )}
                  </div>
                </td>
                <td className="px-4 py-3 font-medium text-zinc-200">{inc.attack_type}</td>
                <td className="px-4 py-3">
                  <SeverityBadge severity={inc.severity} />
                </td>
                <td className="px-4 py-3">
                  <StatusPill status={inc.status} />
                </td>
                <td className="px-4 py-3 font-mono text-zinc-300">
                  {inc.source_ip || "Cluster"}
                </td>
                <td className="px-4 py-3 font-mono text-zinc-300">{inc.event_count}</td>
                <td className="px-4 py-3 text-zinc-300">
                  {inc.assigned_to_username || <span className="text-zinc-500">Unassigned</span>}
                </td>
                <td className="px-4 py-3 text-right">
                  {inc.status === "OPEN" && !inc.assigned_to ? (
                    <button
                      type="button"
                      onClick={() => handleClaim(inc.id)}
                      className="inline-flex items-center gap-1 rounded-md border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-1 text-xs font-medium text-zinc-200 hover:bg-cyan-500/25"
                    >
                      <UserCheck className="h-3.5 w-3.5" />
                      Claim
                    </button>
                  ) : (
                    <Link
                      to={`/incidents/${inc.id}`}
                      className="text-zinc-200 hover:underline"
                    >
                      Inspect
                    </Link>
                  )}
                </td>
              </tr>
            ))}
            {!isLoading && incidents.length === 0 && (
              <tr>
                <td colSpan={8} className="px-4 py-8 text-center text-zinc-500">
                  No incidents found for the selected filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
