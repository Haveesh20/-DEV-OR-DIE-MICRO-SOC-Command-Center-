import {
  useCallback,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

import { api, clearStoredTokens, getStoredTokens } from "../services/api";
import type { RegisterPayload, User, UserRole } from "../types/soc";
import { AuthContext, type AuthContextValue } from "./authContext";

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);

  useEffect(() => {
    let active = true;
    const init = async () => {
      const { access } = getStoredTokens();
      if (!access) {
        if (active) setIsLoading(false);
        return;
      }
      try {
        const profile = await api.me();
        if (active) setUser(profile);
      } catch {
        clearStoredTokens();
        if (active) setUser(null);
      } finally {
        if (active) setIsLoading(false);
      }
    };
    init();
    return () => {
      active = false;
    };
  }, []);

  const login = useCallback(async (username: string, password: string, role?: UserRole) => {
    const res = await api.login(username, password, role);
    setUser(res.user);
    return res.user;
  }, []);

  const register = useCallback(async (payload: RegisterPayload) => {
    const res = await api.register(payload);
    setUser(res.user);
    return res.user;
  }, []);

  const logout = useCallback(() => {
    clearStoredTokens();
    setUser(null);
  }, []);

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      isAuthenticated: Boolean(user),
      isAdmin: user?.role === "ADMIN",
      isAnalystOrAdmin: user?.role === "ADMIN" || user?.role === "ANALYST",
      isEndUser: user?.role === "USER",
      isLoading,
      login,
      register,
      logout,
    }),
    [user, isLoading, login, register, logout],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
