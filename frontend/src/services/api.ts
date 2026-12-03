import type {
  AnalystActivity,
  AnalyticsSummary,
  ChatbotReply,
  CreateRulePayload,
  CreateUserPayload,
  DetectionRule,
  GeoDistributionPoint,
  HealthResponse,
  Incident,
  IncidentDetail,
  LoginResponse,
  PaginatedLogs,
  PaginatedUserLogs,
  RegisterPayload,
  SimulatorMode,
  SimulatorState,
  TopAttackerIP,
  TrendBucket,
  UpdateIncidentPayload,
  User,
  UserActivitySummary,
  UserRole,
} from "../types/soc";

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || "http://localhost:8000/api/v1";

const ACCESS_KEY = "soc_sentinel_access_token";
const REFRESH_KEY = "soc_sentinel_refresh_token";

export function getStoredTokens() {
  return {
    access: localStorage.getItem(ACCESS_KEY),
    refresh: localStorage.getItem(REFRESH_KEY),
  };
}

export function setStoredTokens(access: string, refresh: string) {
  localStorage.setItem(ACCESS_KEY, access);
  localStorage.setItem(REFRESH_KEY, refresh);
}

export function clearStoredTokens() {
  localStorage.removeItem(ACCESS_KEY);
  localStorage.removeItem(REFRESH_KEY);
}

export class ApiError extends Error {
  status: number;
  data: unknown;

  constructor(status: number, message: string, data?: unknown) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

async function refreshAccessToken(): Promise<string | null> {
  const { refresh } = getStoredTokens();
  if (!refresh) return null;

  const response = await fetch(`${API_BASE_URL}/auth/refresh`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh }),
  });

  if (!response.ok) {
    clearStoredTokens();
    return null;
  }

  const data = (await response.json()) as { access: string; refresh?: string };
  localStorage.setItem(ACCESS_KEY, data.access);
  if (data.refresh) {
    localStorage.setItem(REFRESH_KEY, data.refresh);
  }
  return data.access;
}

async function request<T>(
  path: string,
  options: RequestInit = {},
  retryOnAuthError = true,
): Promise<T> {
  const { access } = getStoredTokens();
  const headers = new Headers(options.headers);
  if (!headers.has("Content-Type") && options.body) {
    headers.set("Content-Type", "application/json");
  }
  if (access) {
    headers.set("Authorization", `Bearer ${access}`);
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...options,
    headers,
  });

  if (response.status === 401 && retryOnAuthError) {
    const newAccess = await refreshAccessToken();
    if (newAccess) {
      return request<T>(path, options, false);
    }
  }

  const text = await response.text();
  const data = text ? JSON.parse(text) : null;

  if (!response.ok) {
    let detail = `Request failed with status ${response.status}`;
    if (data && typeof data === "object") {
      if ("detail" in data && data.detail) {
        detail = String(data.detail);
      } else {
        const entries = Object.entries(data as Record<string, unknown>);
        if (entries.length > 0) {
          detail = entries
            .map(([field, msg]) =>
              Array.isArray(msg) ? `${field}: ${msg.join(", ")}` : `${field}: ${String(msg)}`,
            )
            .join(" | ");
        }
      }
    }
    throw new ApiError(response.status, detail, data);
  }

  return data as T;
}

function buildQuery(params: Record<string, string | number | undefined>) {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== "") {
      search.set(k, String(v));
    }
  });
  const str = search.toString();
  return str ? `?${str}` : "";
}

export const api = {
  health: () => request<HealthResponse>("/health/", {}, false),

  login: async (username: string, password: string, role?: UserRole): Promise<LoginResponse> => {
    const payload: Record<string, string> = { username, password };
    if (role) payload.role = role;
    const data = await request<LoginResponse>(
      "/auth/login",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      false,
    );
    setStoredTokens(data.access, data.refresh);
    return data;
  },

  register: async (payload: RegisterPayload): Promise<LoginResponse> => {
    const data = await request<LoginResponse>(
      "/auth/register",
      {
        method: "POST",
        body: JSON.stringify(payload),
      },
      false,
    );
    setStoredTokens(data.access, data.refresh);
    return data;
  },

  me: () => request<User>("/auth/me"),

  // Users (Admin)
  listUsers: () => request<{ results: User[] } | User[]>("/admin/users"),
  createUser: (payload: CreateUserPayload) =>
    request<User>("/admin/users", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateUser: (id: string, payload: Partial<Pick<User, "role" | "is_active" | "system_id">>) =>
    request<User>(`/admin/users/${id}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  // User-scoped portal & chatbot
  getMyLogs: (params: {
    page?: number;
    page_size?: number;
    attack_type?: string;
    severity?: string;
    condition?: string;
    q?: string;
  }) => request<PaginatedUserLogs>(`/my/logs${buildQuery(params)}`),

  getMySummary: () => request<UserActivitySummary>("/my/summary"),

  getMyResolvedIncidents: (params: {
    severity?: string;
    attack_type?: string;
    reopened_only?: boolean;
  }) =>
    request<{ count: number; results: Incident[] }>(
      `/my/resolved-incidents${buildQuery({
        ...params,
        reopened_only: params.reopened_only ? "true" : undefined,
      })}`,
    ),

  askChatbot: (message: string) =>
    request<ChatbotReply>("/my/chat", {
      method: "POST",
      body: JSON.stringify({ message }),
    }),

  simulateMyActivity: () =>
    request<{ ingested: number; summary: UserActivitySummary }>("/my/simulate", {
      method: "POST",
    }),

  // Logs
  listLogs: (params: {
    page?: number;
    page_size?: number;
    attack_type?: string;
    severity?: string;
    source_ip?: string;
    q?: string;
  }) => request<PaginatedLogs>(`/logs${buildQuery(params)}`),

  // Incidents
  listIncidents: (params: {
    status?: string;
    exclude_status?: string;
    severity?: string;
    attack_type?: string;
    assigned_to?: string;
    reopened_only?: boolean;
    page?: number;
  }) =>
    request<{ count: number; results: Incident[] }>(
      `/incidents${buildQuery({
        ...params,
        reopened_only: params.reopened_only ? "true" : undefined,
      })}`,
    ),

  getIncident: (id: string) => request<IncidentDetail>(`/incidents/${id}`),

  updateIncident: (id: string, payload: UpdateIncidentPayload) =>
    request<IncidentDetail>(`/incidents/${id}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  // Analytics
  getAnalyticsSummary: () => request<AnalyticsSummary>("/analytics/summary"),
  getAnalyticsTrends: (range: "1h" | "24h" = "1h") =>
    request<{ range: string; buckets: TrendBucket[] }>(`/analytics/trends?range=${range}`),
  getTopIPs: (limit = 8) => request<{ results: TopAttackerIP[] }>(`/analytics/top-ips?limit=${limit}`),
  getGeoDistribution: () => request<{ locations: GeoDistributionPoint[] }>("/analytics/geo"),
  getAnalystActivity: () => request<{ results: AnalystActivity[] }>("/analytics/analysts"),

  // Rules & Simulator (Admin)
  listRules: () => request<DetectionRule[]>("/admin/rules"),
  createRule: (payload: CreateRulePayload) =>
    request<DetectionRule>("/admin/rules", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateRule: (id: string, payload: Partial<CreateRulePayload>) =>
    request<DetectionRule>(`/admin/rules/${id}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),
  deleteRule: (id: string) =>
    request<void>(`/admin/rules/${id}`, {
      method: "DELETE",
    }),

  getSimulatorMode: () => request<SimulatorState>("/admin/simulator/mode"),
  setSimulatorMode: (payload: {
    mode: SimulatorMode;
    attack_type?: string | null;
    trigger_burst?: boolean;
  }) =>
    request<SimulatorState>("/admin/simulator/mode", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
};
