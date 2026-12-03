import { type FormEvent, useCallback, useEffect, useState } from "react";
import { Flame, Plus, Power, Trash2 } from "lucide-react";

import { SeverityBadge } from "../components/common/SeverityBadge";
import { api, ApiError } from "../services/api";
import type { AttackType, DetectionRule, Severity, SimulatorMode } from "../types/soc";

export function RulesAdminPage() {
  const [rules, setRules] = useState<DetectionRule[]>([]);
  const [simMode, setSimMode] = useState<SimulatorMode>("normal");
  const [customAttack, setCustomAttack] = useState<AttackType>("BRUTE_FORCE");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Create rule form
  const [name, setName] = useState("");
  const [attackType, setAttackType] = useState<AttackType | "ANY">("BRUTE_FORCE");
  const [threshold, setThreshold] = useState(5);
  const [windowSecs, setWindowSecs] = useState(60);
  const [cooldownSecs, setCooldownSecs] = useState(300);
  const [severity, setSeverity] = useState<Severity>("HIGH");

  const loadData = useCallback(async () => {
    try {
      const [rulesData, simData] = await Promise.all([api.listRules(), api.getSimulatorMode()]);
      setRules(rulesData);
      setSimMode(simData.mode);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleModeChange = async (mode: SimulatorMode, triggerBurst = false) => {
    setError(null);
    setStatusMsg(null);
    try {
      const res = await api.setSimulatorMode({
        mode,
        attack_type: mode === "custom_attack" ? customAttack : null,
        trigger_burst: triggerBurst,
      });
      setSimMode(res.mode);
      setStatusMsg(
        triggerBurst
          ? `Simulator set to '${res.mode}' and ingested ${res.burst_events_ingested || 0} burst events.`
          : `Simulator mode updated to '${res.mode}'.`,
      );
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to update simulator mode.");
    }
  };

  const handleToggleRule = async (rule: DetectionRule) => {
    try {
      await api.updateRule(rule.id, { is_enabled: !rule.is_enabled });
      loadData();
    } catch {
      // ignore
    }
  };

  const handleDeleteRule = async (ruleId: string) => {
    try {
      await api.deleteRule(ruleId);
      loadData();
    } catch {
      // ignore
    }
  };

  const handleCreateRule = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await api.createRule({
        name,
        attack_type: attackType,
        threshold_count: threshold,
        window_seconds: windowSecs,
        cooldown_seconds: cooldownSecs,
        severity,
        is_enabled: true,
      });
      setName("");
      loadData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create rule.");
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-white">Detection Rules & Simulator</h1>
        <p className="text-sm text-zinc-400">
          Configure sliding-window correlation rules and control live attack traffic generation.
        </p>
      </div>

      {statusMsg && (
        <div className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-300">
          {statusMsg}
        </div>
      )}
      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Simulator Controls */}
      <div className="rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-sm font-semibold text-zinc-200">Attack Simulator Controls</h2>
            <p className="text-xs text-zinc-400">
              Current mode: <span className="font-mono font-semibold text-zinc-200">{simMode}</span>
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {(["idle", "normal", "spike"] as SimulatorMode[]).map((mode) => (
              <button
                key={mode}
                type="button"
                onClick={() => handleModeChange(mode)}
                className={`rounded-lg border px-3 py-1.5 text-xs font-medium capitalize transition ${
                  simMode === mode
                    ? "border-emerald-400 bg-emerald-400 text-zinc-950"
                    : "border-white/[0.14] bg-[#1c1c1f] text-zinc-300 hover:border-slate-600"
                }`}
              >
                {mode}
              </button>
            ))}

            <select
              value={customAttack}
              onChange={(e) => setCustomAttack(e.target.value as AttackType)}
              className="rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-2.5 py-1.5 text-xs text-zinc-200"
            >
              <option value="BRUTE_FORCE">Brute Force</option>
              <option value="SQLI">SQL Injection</option>
              <option value="XSS">XSS</option>
              <option value="PORT_SCAN">Port Scan</option>
            </select>

            <button
              type="button"
              onClick={() => handleModeChange("spike", true)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-rose-500 px-3.5 py-1.5 text-xs font-semibold text-white transition hover:bg-rose-400"
            >
              <Flame className="h-3.5 w-3.5" />
              Trigger Attack Burst
            </button>
          </div>
        </div>
      </div>

      {/* Create Rule Form */}
      <form
        onSubmit={handleCreateRule}
        className="grid gap-3 rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-5 sm:grid-cols-2 lg:grid-cols-6"
      >
        <input
          type="text"
          required
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="Rule name"
          className="rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-3 py-2 text-xs text-white lg:col-span-2"
        />
        <select
          value={attackType}
          onChange={(e) => setAttackType(e.target.value as AttackType | "ANY")}
          className="rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-3 py-2 text-xs text-zinc-200"
        >
          <option value="BRUTE_FORCE">BRUTE_FORCE</option>
          <option value="SQLI">SQLI</option>
          <option value="XSS">XSS</option>
          <option value="PORT_SCAN">PORT_SCAN</option>
          <option value="ANY">ANY</option>
        </select>
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value as Severity)}
          className="rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-3 py-2 text-xs text-zinc-200"
        >
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>
        <div className="flex items-center gap-2">
          <input
            type="number"
            min={1}
            value={threshold}
            onChange={(e) => setThreshold(Number(e.target.value))}
            title="Threshold count"
            className="w-1/3 rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-2 py-2 text-xs text-white"
          />
          <input
            type="number"
            min={5}
            value={windowSecs}
            onChange={(e) => setWindowSecs(Number(e.target.value))}
            title="Window (seconds)"
            className="w-1/3 rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-2 py-2 text-xs text-white"
          />
          <input
            type="number"
            min={10}
            value={cooldownSecs}
            onChange={(e) => setCooldownSecs(Number(e.target.value))}
            title="Cooldown (seconds)"
            className="w-1/3 rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-2 py-2 text-xs text-white"
          />
        </div>
        <button
          type="submit"
          className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-400 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-emerald-300"
        >
          <Plus className="h-3.5 w-3.5" />
          Add Rule
        </button>
      </form>

      {/* Rules Table */}
      <div className="overflow-x-auto rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-white/[0.12] bg-[#1c1c1f] text-zinc-400">
            <tr>
              <th className="px-4 py-3">Rule Name</th>
              <th className="px-4 py-3">Attack Type</th>
              <th className="px-4 py-3">Condition</th>
              <th className="px-4 py-3">Cooldown</th>
              <th className="px-4 py-3">Severity</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-white/[0.07]">
            {rules.map((rule) => (
              <tr key={rule.id} className="hover:bg-white/[0.03]">
                <td className="px-4 py-3 font-medium text-white">{rule.name}</td>
                <td className="px-4 py-3 font-mono text-zinc-200">{rule.attack_type}</td>
                <td className="px-4 py-3 font-mono text-zinc-300">
                  &gt;= {rule.threshold_count} in {rule.window_seconds}s
                </td>
                <td className="px-4 py-3 font-mono text-zinc-400">{rule.cooldown_seconds}s</td>
                <td className="px-4 py-3">
                  <SeverityBadge severity={rule.severity} />
                </td>
                <td className="px-4 py-3">
                  <span
                    className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                      rule.is_enabled
                        ? "bg-emerald-500/15 text-emerald-300"
                        : "bg-[#27272a] text-zinc-500"
                    }`}
                  >
                    {rule.is_enabled ? "Enabled" : "Disabled"}
                  </span>
                </td>
                <td className="flex justify-end gap-2 px-4 py-3">
                  <button
                    type="button"
                    onClick={() => handleToggleRule(rule)}
                    className="rounded-md border border-white/[0.14] p-1.5 text-zinc-300 hover:border-white/30"
                    title={rule.is_enabled ? "Disable rule" : "Enable rule"}
                  >
                    <Power className="h-3.5 w-3.5" />
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDeleteRule(rule.id)}
                    className="rounded-md border border-white/[0.14] p-1.5 text-rose-400 hover:border-rose-500/40"
                    title="Delete rule"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
