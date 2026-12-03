import type { IncidentStatus } from "../../types/soc";

const STYLES: Record<IncidentStatus, string> = {
  OPEN: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  IN_PROGRESS: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  RESOLVED: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
};

const LABELS: Record<IncidentStatus, string> = {
  OPEN: "Open",
  IN_PROGRESS: "In Progress",
  RESOLVED: "Resolved",
};

export function StatusPill({ status }: { status: IncidentStatus }) {
  return (
    <span
      className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${
        STYLES[status] || STYLES.OPEN
      }`}
    >
      {LABELS[status] || status}
    </span>
  );
}
