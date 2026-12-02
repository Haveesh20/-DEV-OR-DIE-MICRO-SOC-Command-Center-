import { ShieldOff } from "lucide-react";
import { Link } from "react-router-dom";

export function UnauthorizedPage() {
  return (
    <div className="flex min-h-[60vh] flex-col items-center justify-center text-center">
      <div className="mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-rose-500/15 text-rose-400">
        <ShieldOff className="h-7 w-7" />
      </div>
      <h1 className="text-2xl font-bold text-slate-100">403 — Access Denied</h1>
      <p className="mt-2 max-w-md text-sm text-slate-400">
        Your current SOC role does not have permission to access this administrative console.
      </p>
      <Link
        to="/"
        className="mt-6 rounded-lg bg-cyan-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-cyan-400"
      >
        Return to SOC Overview
      </Link>
    </div>
  );
}
