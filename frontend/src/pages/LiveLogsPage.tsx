import { useCallback, useEffect, useState } from "react";
import { Pause, Play, Search } from "lucide-react";
import { Link } from "react-router-dom";

import { SeverityBadge } from "../components/common/SeverityBadge";
import { api } from "../services/api";
import { useSOCWebSocket, type WSEnvelope } from "../services/websocket";
import type { AttackLog } from "../types/soc";

export function LiveLogsPage() {
  const [logs, setLogs] = useState<AttackLog[]>([]);
  const [totalCount, setTotalCount] = useState(0);
  const [page, setPage] = useState(1);
  const [attackType, setAttackType] = useState("");
  const [severity, setSeverity] = useState("");
  const [search, setSearch] = useState("");
  const [streaming, setStreaming] = useState(true);
  const [isLoading, setIsLoading] = useState(true);

  const fetchLogs = useCallback(async () => {
    setIsLoading(true);
    try {
      const res = await api.listLogs({
        page,
        page_size: 25,
        attack_type: attackType || undefined,
        severity: severity || undefined,
        q: search || undefined,
      });
      setLogs(res.results);
      setTotalCount(res.count);
    } catch {
      // ignore transient error
    } finally {
      setIsLoading(false);
    }
  }, [page, attackType, severity, search]);

  useEffect(() => {
    fetchLogs();
  }, [fetchLogs]);

  const handleWsEvent = useCallback(
    (msg: WSEnvelope) => {
      if (!streaming || page !== 1 || msg.event !== "log.new") return;
      const incoming = msg.data as AttackLog;
      if (attackType && incoming.attack_type !== attackType) return;
      if (severity && incoming.severity !== severity) return;
      if (
        search &&
        !`${incoming.source_ip} ${incoming.target_endpoint} ${incoming.payload_snippet}`
          .toLowerCase()
          .includes(search.toLowerCase())
      ) {
        return;
      }
      setLogs((prev) => [incoming, ...prev].slice(0, 50));
      setTotalCount((c) => c + 1);
    },
    [streaming, page, attackType, severity, search],
  );

  useSOCWebSocket(handleWsEvent);

  const totalPages = Math.max(1, Math.ceil(totalCount / 25));

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-white">Live Attack Log Stream</h1>
          <p className="text-sm text-zinc-400">
            Real-time MongoDB log tail ({totalCount.toLocaleString()} total events).
          </p>
        </div>

        <button
          type="button"
          onClick={() => setStreaming((s) => !s)}
          className={`flex items-center gap-2 rounded-lg border px-3 py-2 text-xs font-medium transition ${
            streaming
              ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
              : "border-white/[0.14] bg-[#1c1c1f] text-zinc-300"
          }`}
        >
          {streaming ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
          {streaming ? "Streaming Live" : "Stream Paused"}
        </button>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3 rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-3">
        <div className="relative min-w-[220px] flex-1">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-zinc-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setPage(1);
              setSearch(e.target.value);
            }}
            placeholder="Search IP, endpoint, or payload..."
            className="w-full rounded-lg border border-white/[0.14] bg-[#1c1c1f] py-1.5 pl-9 pr-3 text-xs text-white outline-none focus:border-white/40"
          />
        </div>

        <select
          value={attackType}
          onChange={(e) => {
            setPage(1);
            setAttackType(e.target.value);
          }}
          className="rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-3 py-1.5 text-xs text-zinc-200"
        >
          <option value="">All Attack Types</option>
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
          className="rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-3 py-1.5 text-xs text-zinc-200"
        >
          <option value="">All Severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>
      </div>

      {/* Log Table */}
      <div className="overflow-x-auto rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-white/[0.12] bg-[#1c1c1f] text-zinc-400">
            <tr>
              <th className="px-4 py-3">Timestamp</th>
              <th className="px-4 py-3">Source IP</th>
              <th className="px-4 py-3">System</th>
              <th className="px-4 py-3">Type</th>
              <th className="px-4 py-3">Severity</th>
              <th className="px-4 py-3">Target</th>
              <th className="px-4 py-3">Payload / Details</th>
              <th className="px-4 py-3">Incident</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-white/[0.07]">
            {logs.map((log) => (
              <tr key={log.id || log.event_id} className="hover:bg-white/[0.03]">
                <td className="whitespace-nowrap px-4 py-2.5 font-mono text-zinc-400">
                  {new Date(log.timestamp).toLocaleTimeString()}
                </td>
                <td className="whitespace-nowrap px-4 py-2.5 font-mono text-zinc-200">
                  {log.source_ip}
                  {log.geo?.country_code && (
                    <span className="ml-1.5 text-[10px] text-zinc-500">
                      [{log.geo.country_code}]
                    </span>
                  )}
                </td>
                <td className="whitespace-nowrap px-4 py-2.5 font-mono text-emerald-300">
                  {log.system_id || <span className="text-zinc-600">—</span>}
                </td>
                <td className="whitespace-nowrap px-4 py-2.5 font-medium text-zinc-200">
                  {log.attack_type}
                </td>
                <td className="whitespace-nowrap px-4 py-2.5">
                  <SeverityBadge severity={log.severity} />
                </td>
                <td className="whitespace-nowrap px-4 py-2.5 font-mono text-zinc-300">
                  {log.http_method} {log.target_endpoint}
                </td>
                <td className="max-w-xs truncate px-4 py-2.5 font-mono text-zinc-400">
                  {log.payload_snippet}
                </td>
                <td className="whitespace-nowrap px-4 py-2.5">
                  {log.incident_id ? (
                    <Link
                      to={`/incidents/${log.incident_id}`}
                      className="text-zinc-200 hover:underline"
                    >
                      View
                    </Link>
                  ) : (
                    <span className="text-zinc-600">—</span>
                  )}
                </td>
              </tr>
            ))}
            {!isLoading && logs.length === 0 && (
              <tr>
                <td colSpan={8} className="px-4 py-8 text-center text-zinc-500">
                  No logs match the current filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      <div className="flex items-center justify-between text-xs text-zinc-400">
        <span>
          Page {page} of {totalPages}
        </span>
        <div className="flex gap-2">
          <button
            type="button"
            disabled={page <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            className="rounded-lg border border-white/[0.14] px-3 py-1.5 disabled:opacity-40"
          >
            Previous
          </button>
          <button
            type="button"
            disabled={page >= totalPages}
            onClick={() => setPage((p) => p + 1)}
            className="rounded-lg border border-white/[0.14] px-3 py-1.5 disabled:opacity-40"
          >
            Next
          </button>
        </div>
      </div>
    </div>
  );
}
