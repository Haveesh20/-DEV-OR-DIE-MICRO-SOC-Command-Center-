import type { UserRole } from "../../types/soc";

const ROLE_STYLES: Record<UserRole, string> = {
  ADMIN: "border border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  ANALYST: "border border-cyan-500/40 bg-cyan-500/15 text-cyan-300",
  USER: "border border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
};

export function RoleBadge({ role }: { role: UserRole }) {
  return (
    <span
      className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-semibold tracking-wide ${
        ROLE_STYLES[role] || ROLE_STYLES.USER
      }`}
    >
      {role}
    </span>
  );
}
