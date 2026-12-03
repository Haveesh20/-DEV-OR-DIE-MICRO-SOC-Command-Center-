import { createContext, useContext } from "react";

import type { RegisterPayload, User, UserRole } from "../types/soc";

export interface AuthContextValue {
  user: User | null;
  isAuthenticated: boolean;
  isAdmin: boolean;
  isAnalystOrAdmin: boolean;
  isEndUser: boolean;
  isLoading: boolean;
  login: (username: string, password: string, role?: UserRole) => Promise<User>;
  register: (payload: RegisterPayload) => Promise<User>;
  logout: () => void;
}

export const AuthContext = createContext<AuthContextValue | null>(null);

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used inside AuthProvider");
  }
  return ctx;
}
