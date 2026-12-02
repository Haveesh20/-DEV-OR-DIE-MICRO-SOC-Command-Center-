import type { UserRole } from "../../types/soc";

export function RoleBadge({ role }: { role: UserRole }) {
  const isAdmin = role === "ADMIN";
  return (
    <span
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold tracking-wide ${
        isAdmin
          ? "border border-amber-500/40 bg-amber-500/15 text-amber-300"
          : "border border-cyan-500/40 bg-cyan-500/15 text-cyan-300"
      }`}
    >
      {role}
    </span>
  );
}
