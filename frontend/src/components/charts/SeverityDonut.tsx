import type { Severity } from "../../types/soc";

const SEGMENTS: { key: Severity; label: string; color: string }[] = [
  { key: "CRITICAL", label: "Critical", color: "#f43f5e" },
  { key: "HIGH", label: "High", color: "#f97316" },
  { key: "MEDIUM", label: "Medium", color: "#f59e0b" },
  { key: "LOW", label: "Low", color: "#38bdf8" },
];

export function SeverityDonut({
  breakdown,
}: {
  breakdown: Record<Severity, number>;
}) {
  const total = SEGMENTS.reduce((sum, s) => sum + (breakdown[s.key] || 0), 0);
  const radius = 54;
  const circumference = 2 * Math.PI * radius;

  let cumulative = 0;

  return (
    <div className="flex flex-col items-center gap-5 sm:flex-row">
      <div className="relative h-36 w-36 shrink-0">
        <svg viewBox="0 0 140 140" className="h-full w-full -rotate-90">
          <circle
            cx="70"
            cy="70"
            r={radius}
            fill="none"
            stroke="#1e293b"
            strokeWidth="16"
          />
          {total > 0 &&
            SEGMENTS.map((seg) => {
              const value = breakdown[seg.key] || 0;
              if (value === 0) return null;
              const dashLength = (value / total) * circumference;
              const dashOffset = -cumulative;
              cumulative += dashLength;
              return (
                <circle
                  key={seg.key}
                  cx="70"
                  cy="70"
                  r={radius}
                  fill="none"
                  stroke={seg.color}
                  strokeWidth="16"
                  strokeDasharray={`${dashLength} ${circumference - dashLength}`}
                  strokeDashoffset={dashOffset}
                />
              );
            })}
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="text-2xl font-bold text-slate-100">{total}</span>
          <span className="text-[11px] text-slate-400">Incidents</span>
        </div>
      </div>

      <div className="w-full space-y-2">
        {SEGMENTS.map((seg) => {
          const count = breakdown[seg.key] || 0;
          const pct = total > 0 ? Math.round((count / total) * 100) : 0;
          return (
            <div key={seg.key} className="flex items-center justify-between text-xs">
              <div className="flex items-center gap-2">
                <span
                  className="h-2.5 w-2.5 rounded-full"
                  style={{ backgroundColor: seg.color }}
                />
                <span className="text-slate-300">{seg.label}</span>
              </div>
              <span className="font-mono text-slate-400">
                {count} ({pct}%)
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
