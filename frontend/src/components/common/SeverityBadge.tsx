import type { Severity } from "../../types/soc";

const STYLES: Record<Severity, string> = {
  CRITICAL: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  HIGH: "border-orange-500/40 bg-orange-500/15 text-orange-300",
  MEDIUM: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  LOW: "border-sky-500/40 bg-sky-500/15 text-sky-300",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold tracking-wide ${
        STYLES[severity] || STYLES.MEDIUM
      }`}
    >
      {severity}
    </span>
  );
}
