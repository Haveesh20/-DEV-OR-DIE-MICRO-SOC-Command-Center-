import type { TrendBucket } from "../../types/soc";

const SERIES = [
  { key: "BRUTE_FORCE" as const, label: "Brute Force", color: "#f59e0b" },
  { key: "SQLI" as const, label: "SQLi", color: "#f43f5e" },
  { key: "XSS" as const, label: "XSS", color: "#38bdf8" },
  { key: "PORT_SCAN" as const, label: "Port Scan", color: "#a855f7" },
];

export function AttackTrendsChart({ buckets }: { buckets: TrendBucket[] }) {
  const width = 640;
  const height = 220;
  const padLeft = 36;
  const padRight = 16;
  const padTop = 16;
  const padBottom = 28;
  const chartW = width - padLeft - padRight;
  const chartH = height - padTop - padBottom;

  const maxVal = Math.max(
    5,
    ...buckets.flatMap((b) => [b.BRUTE_FORCE, b.SQLI, b.XSS, b.PORT_SCAN]),
  );

  const xFor = (idx: number) =>
    buckets.length <= 1 ? padLeft : padLeft + (idx / (buckets.length - 1)) * chartW;
  const yFor = (val: number) => padTop + chartH - (val / maxVal) * chartH;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-4 text-xs text-slate-400">
        {SERIES.map((s) => (
          <div key={s.key} className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: s.color }} />
            <span>{s.label}</span>
          </div>
        ))}
      </div>

      <svg viewBox={`0 0 ${width} ${height}`} className="w-full overflow-visible">
        {[0, 0.25, 0.5, 0.75, 1].map((pct) => {
          const y = padTop + chartH * (1 - pct);
          const labelVal = Math.round(maxVal * pct);
          return (
            <g key={pct}>
              <line
                x1={padLeft}
                y1={y}
                x2={width - padRight}
                y2={y}
                stroke="#1e293b"
                strokeDasharray="3 3"
              />
              <text
                x={padLeft - 8}
                y={y + 4}
                textAnchor="end"
                className="fill-slate-500 text-[10px]"
              >
                {labelVal}
              </text>
            </g>
          );
        })}

        {SERIES.map((s) => {
          if (buckets.length === 0) return null;
          const points = buckets
            .map((b, idx) => `${xFor(idx).toFixed(1)},${yFor(b[s.key]).toFixed(1)}`)
            .join(" ");
          return (
            <polyline
              key={s.key}
              fill="none"
              stroke={s.color}
              strokeWidth="2"
              strokeLinejoin="round"
              strokeLinecap="round"
              points={points}
            />
          );
        })}

        {buckets.map((b, idx) => {
          if (buckets.length > 12 && idx % 3 !== 0 && idx !== buckets.length - 1) return null;
          if (buckets.length <= 12 && idx % 2 !== 0 && idx !== buckets.length - 1) return null;
          return (
            <text
              key={b.bucket}
              x={xFor(idx)}
              y={height - 6}
              textAnchor="middle"
              className="fill-slate-500 text-[10px]"
            >
              {b.bucket}
            </text>
          );
        })}
      </svg>
    </div>
  );
}
