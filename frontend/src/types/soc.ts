export type UserRole = "ADMIN" | "ANALYST";

export type AttackType = "XSS" | "SQLI" | "PORT_SCAN" | "BRUTE_FORCE" | "ANOMALY_SPIKE";

export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type IncidentStatus = "OPEN" | "IN_PROGRESS" | "RESOLVED";

export interface User {
  id: string;
  username: string;
  email: string;
  first_name: string;
  last_name: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
}

export interface LoginResponse {
  access: string;
  refresh: string;
  user: User;
}

export interface HealthResponse {
  status: "ok" | "degraded";
  service: string;
  database: string;
}

export interface CreateUserPayload {
  username: string;
  email: string;
  password: string;
  first_name?: string;
  last_name?: string;
  role: UserRole;
}
