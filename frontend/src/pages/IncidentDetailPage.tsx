import { type FormEvent, useCallback, useEffect, useState } from "react";
import { ArrowLeft, CheckCircle2, ShieldCheck } from "lucide-react";
import { Link, useParams } from "react-router-dom";

import { useAuth } from "../app/authContext";
import { SeverityBadge } from "../components/common/SeverityBadge";
import { StatusPill } from "../components/common/StatusPill";
import { api, ApiError } from "../services/api";
import type { IncidentDetail, IncidentStatus, User } from "../types/soc";

export function IncidentDetailPage() {
  const { id } = useParams<{ id: string }>();
  const { user, isAdmin } = useAuth();
  const [incident, setIncident] = useState<IncidentDetail | null>(null);
  const [analysts, setAnalysts] = useState<User[]>([]);
  const [notes, setNotes] = useState("");
  const [comment, setComment] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const loadDetail = useCallback(async () => {
    if (!id) return;
    try {
      const data = await api.getIncident(id);
      setIncident(data);
      setNotes(data.resolution_notes || "");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load incident.");
    }
  }, [id]);

  useEffect(() => {
    loadDetail();
    if (isAdmin) {
      api
        .listUsers()
        .then((res) => setAnalysts(Array.isArray(res) ? res : res.results))
        .catch(() => {});
    }
  }, [loadDetail, isAdmin]);

  const handleUpdate = async (payload: {
    status?: IncidentStatus;
    assigned_to?: string | null;
    resolution_notes?: string;
    comment?: string;
  }) => {
    if (!id) return;
    setSaving(true);
    setError(null);
    try {
      const updated = await api.updateIncident(id, payload);
      setIncident(updated);
      setNotes(updated.resolution_notes || "");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Update failed.");
    } finally {
      setSaving(false);
    }
  };

  const handleResolve = async (e: FormEvent) => {
    e.preventDefault();
    await handleUpdate({ status: "RESOLVED", resolution_notes: notes });
  };

  const handleAddComment = async (e: FormEvent) => {
    e.preventDefault();
    if (!comment.trim()) return;
    await handleUpdate({ comment: comment.trim() });
    setComment("");
  };

  if (!incident) {
    return (
      <div className="space-y-4">
        <Link to="/incidents" className="inline-flex items-center gap-1.5 text-xs text-zinc-200">
          <ArrowLeft className="h-3.5 w-3.5" /> Back to Incidents
        </Link>
        <div className="rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-6 text-sm text-zinc-400">
          {error || "Loading incident details..."}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1">
          <Link
            to="/incidents"
            className="inline-flex items-center gap-1.5 text-xs text-zinc-200 hover:underline"
          >
            <ArrowLeft className="h-3.5 w-3.5" /> Back to Incident Queue
          </Link>
          <h1 className="text-xl font-semibold text-white">{incident.title}</h1>
          <p className="text-sm text-zinc-400">{incident.description}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={incident.severity} />
          <StatusPill status={incident.status} />
          {incident.status === "OPEN" && user && (
            <button
              type="button"
              disabled={saving}
              onClick={() => handleUpdate({ assigned_to: user.id, status: "IN_PROGRESS" })}
              className="rounded-lg bg-emerald-400 px-4 py-1.5 text-xs font-semibold text-zinc-950 hover:bg-emerald-300 disabled:opacity-50"
            >
              Claim Incident
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Metadata & Assignment */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-4 text-xs">
          <div className="text-zinc-400">Source IP</div>
          <div className="mt-1 font-mono text-sm font-semibold text-white">
            {incident.source_ip || "Cluster"}
          </div>
        </div>
        <div className="rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-4 text-xs">
          <div className="text-zinc-400">Correlated Events</div>
          <div className="mt-1 font-mono text-sm font-semibold text-white">
            {incident.event_count}
          </div>
        </div>
        <div className="rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-4 text-xs">
          <div className="text-zinc-400">Detected At</div>
          <div className="mt-1 text-sm font-medium text-white">
            {new Date(incident.detected_at).toLocaleString()}
          </div>
        </div>
        <div className="rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-4 text-xs">
          <div className="text-zinc-400">Assigned Analyst</div>
          {isAdmin ? (
            <select
              value={incident.assigned_to || ""}
              disabled={saving}
              onChange={(e) =>
                handleUpdate({ assigned_to: e.target.value ? e.target.value : null })
              }
              className="mt-1 w-full rounded-md border border-white/[0.14] bg-[#1c1c1f] px-2 py-1 text-xs text-zinc-200"
            >
              <option value="">Unassigned</option>
              {analysts.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.username} ({a.role})
                </option>
              ))}
            </select>
          ) : (
            <div className="mt-1 text-sm font-medium text-white">
              {incident.assigned_to_username || "Unassigned"}
            </div>
          )}
        </div>
      </div>

      {/* Remediation Playbook + Resolution Panel */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-5">
          <div className="mb-3 flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-zinc-200">
              Automated Remediation Playbook
            </h2>
          </div>

          {incident.remediation ? (
            <div className="space-y-3 text-xs">
              <div className="flex flex-wrap gap-2">
                <span className="rounded-md border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-zinc-200">
                  {incident.remediation.owasp_category}
                </span>
                <span className="rounded-md border border-purple-500/30 bg-purple-500/10 px-2 py-0.5 text-purple-300">
                  {incident.remediation.mitre_technique}
                </span>
              </div>
              <p className="text-zinc-300">{incident.remediation.summary}</p>
              <div>
                <div className="mb-1 font-semibold text-zinc-200">Immediate Containment Steps</div>
                <ul className="list-inside list-disc space-y-1 text-zinc-400">
                  {incident.remediation.immediate_steps.map((step, i) => (
                    <li key={i}>{step}</li>
                  ))}
                </ul>
              </div>
              <div>
                <div className="mb-1 font-semibold text-zinc-200">Long-Term Hardening</div>
                <ul className="list-inside list-disc space-y-1 text-zinc-400">
                  {incident.remediation.long_term_fixes.map((fix, i) => (
                    <li key={i}>{fix}</li>
                  ))}
                </ul>
              </div>
            </div>
          ) : (
            <p className="text-xs text-zinc-500">No remediation playbook linked.</p>
          )}
        </div>

        <div className="space-y-4 rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-5">
          <h2 className="text-sm font-semibold text-zinc-200">Response & Resolution</h2>
          <form onSubmit={handleResolve} className="space-y-3">
            <textarea
              rows={3}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              placeholder="Document containment actions and root cause findings..."
              className="w-full rounded-lg border border-white/[0.14] bg-[#1c1c1f] p-3 text-xs text-white outline-none focus:border-white/40"
            />
            <div className="flex flex-wrap gap-2">
              {incident.status !== "RESOLVED" && (
                <button
                  type="submit"
                  disabled={saving}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
                >
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  Mark Resolved
                </button>
              )}
              {incident.status === "RESOLVED" && (
                <>
                  <Link
                    to="/incidents/resolved"
                    className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
                  >
                    View in Resolved Archive →
                  </Link>
                  <button
                    type="button"
                    disabled={saving}
                    onClick={() => handleUpdate({ status: "IN_PROGRESS" })}
                    className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
                  >
                    Reopen Incident
                  </button>
                </>
              )}
            </div>
          </form>

          <form onSubmit={handleAddComment} className="flex gap-2 border-t border-white/[0.12] pt-4">
            <input
              type="text"
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              placeholder="Add investigation note to audit log..."
              className="flex-1 rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-3 py-1.5 text-xs text-white outline-none focus:border-white/40"
            />
            <button
              type="submit"
              disabled={saving || !comment.trim()}
              className="rounded-lg border border-white/[0.14] bg-[#27272a] px-3 py-1.5 text-xs font-medium text-zinc-200 hover:bg-slate-700 disabled:opacity-40"
            >
              Comment
            </button>
          </form>
        </div>
      </div>

      {/* Correlated Logs + Audit Trail */}
      <div className="grid gap-6 lg:grid-cols-3">
        <div className="rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-5 lg:col-span-2">
          <h2 className="mb-3 text-sm font-semibold text-zinc-200">
            Correlated Raw Attack Logs ({incident.correlated_logs.length})
          </h2>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-white/[0.10] text-zinc-400">
                <tr>
                  <th className="pb-2">Time</th>
                  <th className="pb-2">Endpoint</th>
                  <th className="pb-2">Payload</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.07]">
                {incident.correlated_logs.map((log) => (
                  <tr key={log.id || log.event_id}>
                    <td className="whitespace-nowrap py-2 pr-3 font-mono text-zinc-400">
                      {new Date(log.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="whitespace-nowrap py-2 pr-3 font-mono text-zinc-200">
                      {log.http_method} {log.target_endpoint}
                    </td>
                    <td className="max-w-sm truncate py-2 font-mono text-zinc-400">
                      {log.payload_snippet}
                    </td>
                  </tr>
                ))}
                {incident.correlated_logs.length === 0 && (
                  <tr>
                    <td colSpan={3} className="py-4 text-zinc-500">
                      No raw logs attached.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-5">
          <div className="mb-3 flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-zinc-200">Audit Timeline</h2>
            {incident.reopen_count > 0 && (
              <span className="rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-300">
                Reopened {incident.reopen_count}{" "}
                {incident.reopen_count === 1 ? "time" : "times"}
              </span>
            )}
          </div>
          <div className="space-y-3 text-xs">
            {incident.audit_logs.map((entry) => (
              <div
                key={entry.id}
                className={`border-l-2 pl-3 ${
                  entry.action === "REOPENED" ? "border-emerald-500" : "border-white/[0.14]"
                }`}
              >
                <div className="font-semibold text-zinc-200">
                  {entry.action}
                  {entry.action === "REOPENED" && entry.details?.reopen_count
                    ? ` (#${String(entry.details.reopen_count)})`
                    : ""}{" "}
                  <span className="text-zinc-400">by {entry.actor_username}</span>
                </div>
                <div className="text-[11px] text-zinc-500">
                  {new Date(entry.created_at).toLocaleString()}
                </div>
                <div className="mt-0.5 font-mono text-[11px] text-zinc-400">
                  {JSON.stringify(entry.details)}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
