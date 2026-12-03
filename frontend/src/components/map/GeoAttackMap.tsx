import { useState } from "react";

import type { GeoDistributionPoint } from "../../types/soc";

// Equirectangular projection onto 800x380 viewBox
function project(lat: number, lng: number): { x: number; y: number } {
  const x = ((lng + 180) / 360) * 800;
  const y = ((90 - lat) / 180) * 380;
  return { x, y };
}

export function GeoAttackMap({ locations }: { locations: GeoDistributionPoint[] }) {
  const [selected, setSelected] = useState<GeoDistributionPoint | null>(null);
  const maxCount = Math.max(1, ...locations.map((l) => l.count));

  return (
    <div className="space-y-3">
      <div className="relative overflow-hidden rounded-2xl border border-white/[0.10] bg-[#1c1c1f]">
        <svg viewBox="0 0 800 380" className="h-64 w-full">
          {/* Lat/Lng graticule */}
          {[95, 190, 285].map((y) => (
            <line key={y} x1="0" y1={y} x2="800" y2={y} stroke="#27272a" strokeWidth="1" />
          ))}
          {[160, 320, 480, 640].map((x) => (
            <line key={x} x1={x} y1="0" x2={x} y2="380" stroke="#27272a" strokeWidth="1" />
          ))}

          {/* Simplified continent silhouettes */}
          <g fill="#27272a" stroke="#3f3f46" strokeWidth="0.8">
            <path d="M 85 65 L 220 55 L 250 115 L 210 170 L 165 185 L 125 145 Z" />
            <path d="M 215 195 L 285 215 L 270 305 L 235 340 L 210 275 Z" />
            <path d="M 370 65 L 460 55 L 475 115 L 405 125 L 375 100 Z" />
            <path d="M 375 135 L 465 135 L 495 210 L 445 305 L 400 265 L 365 185 Z" />
            <path d="M 465 55 L 690 60 L 710 155 L 615 195 L 520 175 L 475 120 Z" />
            <path d="M 635 245 L 725 245 L 735 305 L 650 310 Z" />
          </g>

          {/* Attack origin markers */}
          {locations.map((loc) => {
            const { x, y } = project(loc.lat, loc.lng);
            const ratio = loc.count / maxCount;
            const r = 4 + ratio * 10;
            const color = ratio > 0.65 ? "#f43f5e" : ratio > 0.3 ? "#10b981" : "#34d399";

            return (
              <g
                key={`${loc.country_code}-${loc.city}`}
                className="cursor-pointer"
                onClick={() => setSelected(loc)}
              >
                <circle cx={x} cy={y} r={r * 1.9} fill={color} opacity={0.18} />
                <circle cx={x} cy={y} r={r} fill={color} stroke="#09090b" strokeWidth="1.5" />
              </g>
            );
          })}
        </svg>

        {selected && (
          <div className="absolute bottom-3 left-3 rounded-xl border border-white/[0.14] bg-[#141416]/95 px-3 py-2 text-xs shadow-lg">
            <div className="font-semibold text-white">
              {selected.city}, {selected.country} ({selected.country_code})
            </div>
            <div className="text-zinc-400">
              {selected.count} events — {selected.attack_types.join(", ")}
            </div>
          </div>
        )}
      </div>

      <div className="flex flex-wrap gap-2">
        {locations.slice(0, 6).map((loc) => (
          <button
            key={`${loc.country_code}-${loc.city}`}
            type="button"
            onClick={() => setSelected(loc)}
            className="rounded-full border border-white/[0.12] bg-[#1c1c1f] px-3 py-1 text-xs text-zinc-300 transition hover:border-white/25"
          >
            <span className="font-semibold text-white">{loc.country_code}</span> {loc.city}:{" "}
            <span className="font-mono text-zinc-200">{loc.count}</span>
          </button>
        ))}
        {locations.length === 0 && (
          <span className="text-xs text-zinc-500">
            Waiting for geo-enriched attack traffic...
          </span>
        )}
      </div>
    </div>
  );
}
