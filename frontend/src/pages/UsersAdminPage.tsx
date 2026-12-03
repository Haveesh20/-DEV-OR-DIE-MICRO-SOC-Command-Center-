import { type FormEvent, useCallback, useEffect, useState } from "react";
import { UserPlus } from "lucide-react";

import { RoleBadge } from "../components/layout/RoleBadge";
import { api, ApiError } from "../services/api";
import type { User, UserRole } from "../types/soc";

export function UsersAdminPage() {
  const [users, setUsers] = useState<User[]>([]);
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState<UserRole>("ANALYST");
  const [systemId, setSystemId] = useState("");
  const [error, setError] = useState<string | null>(null);

  const loadUsers = useCallback(async () => {
    try {
      const res = await api.listUsers();
      setUsers(Array.isArray(res) ? res : res.results);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    loadUsers();
  }, [loadUsers]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await api.createUser({
        username,
        email,
        password,
        role,
        system_id: systemId.trim() || undefined,
      });
      setUsername("");
      setEmail("");
      setPassword("");
      setSystemId("");
      loadUsers();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create user.");
    }
  };

  const handleToggleActive = async (u: User) => {
    try {
      await api.updateUser(u.id, { is_active: !u.is_active });
      loadUsers();
    } catch {
      // ignore
    }
  };

  const handleRoleChange = async (u: User, newRole: UserRole) => {
    try {
      await api.updateUser(u.id, { role: newRole });
      loadUsers();
    } catch {
      // ignore
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-white">Users & RBAC Management</h1>
        <p className="text-sm text-zinc-400">
          Provision SOC Analysts and Admins, and manage access roles.
        </p>
      </div>

      {error && (
        <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-300">
          {error}
        </div>
      )}

      <form
        onSubmit={handleCreate}
        className="grid gap-3 rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl p-5 sm:grid-cols-2 lg:grid-cols-6"
      >
        <input
          type="text"
          required
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          placeholder="Username"
          className="rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-3 py-2 text-xs text-white"
        />
        <input
          type="email"
          required
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          placeholder="Email address"
          className="rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-3 py-2 text-xs text-white"
        />
        <input
          type="password"
          required
          minLength={8}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="Password (min 8 chars)"
          className="rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-3 py-2 text-xs text-white"
        />
        <select
          value={role}
          onChange={(e) => setRole(e.target.value as UserRole)}
          className="rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-3 py-2 text-xs text-zinc-200"
        >
          <option value="ANALYST">ANALYST</option>
          <option value="ADMIN">ADMIN</option>
          <option value="USER">USER</option>
        </select>
        <input
          type="text"
          value={systemId}
          onChange={(e) => setSystemId(e.target.value)}
          placeholder="System ID (e.g. sys-user1)"
          className="rounded-lg border border-white/[0.14] bg-[#1c1c1f] px-3 py-2 text-xs text-white"
        />
        <button
          type="submit"
          className="inline-flex items-center justify-center gap-1.5 rounded-lg bg-emerald-400 px-4 py-2 text-xs font-semibold text-zinc-950 hover:bg-emerald-300"
        >
          <UserPlus className="h-3.5 w-3.5" />
          Provision User
        </button>
      </form>

      <div className="overflow-x-auto rounded-3xl border border-white/[0.14] bg-[#141416] shadow-xl">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-white/[0.12] bg-[#1c1c1f] text-zinc-400">
            <tr>
              <th className="px-4 py-3">Username</th>
              <th className="px-4 py-3">Email</th>
              <th className="px-4 py-3">System ID</th>
              <th className="px-4 py-3">Role</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3 text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-white/[0.07]">
            {users.map((u) => (
              <tr key={u.id} className="hover:bg-white/[0.03]">
                <td className="px-4 py-3 font-medium text-white">{u.username}</td>
                <td className="px-4 py-3 text-zinc-400">{u.email}</td>
                <td className="px-4 py-3 font-mono text-zinc-300">{u.system_id || "—"}</td>
                <td className="px-4 py-3">
                  <div className="flex items-center gap-2">
                    <RoleBadge role={u.role} />
                    <select
                      value={u.role}
                      onChange={(e) => handleRoleChange(u, e.target.value as UserRole)}
                      className="rounded border border-white/[0.14] bg-[#1c1c1f] px-1.5 py-0.5 text-[11px] text-zinc-300"
                    >
                      <option value="ANALYST">ANALYST</option>
                      <option value="ADMIN">ADMIN</option>
                      <option value="USER">USER</option>
                    </select>
                  </div>
                </td>
                <td className="px-4 py-3">
                  <span
                    className={`rounded-full px-2 py-0.5 text-[11px] font-medium ${
                      u.is_active
                        ? "bg-emerald-500/15 text-emerald-300"
                        : "bg-rose-500/15 text-rose-300"
                    }`}
                  >
                    {u.is_active ? "Active" : "Disabled"}
                  </span>
                </td>
                <td className="px-4 py-3 text-right">
                  <button
                    type="button"
                    onClick={() => handleToggleActive(u)}
                    className="rounded-md border border-white/[0.14] px-2.5 py-1 text-xs text-zinc-300 hover:border-white/30"
                  >
                    {u.is_active ? "Disable" : "Enable"}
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
