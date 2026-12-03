export type UserRole = "ADMIN" | "ANALYST" | "USER";

export type AttackType = "XSS" | "SQLI" | "PORT_SCAN" | "BRUTE_FORCE" | "ANOMALY_SPIKE";

export type Severity = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type IncidentStatus = "OPEN" | "IN_PROGRESS" | "RESOLVED";

export type LogCondition = "MONITORED" | "OPEN" | "IN_PROGRESS" | "RESOLVED";

export type SimulatorMode = "idle" | "normal" | "spike" | "custom_attack";

export interface User {
  id: string;
  username: string;
  email: string;
  first_name: string;
  last_name: string;
  role: UserRole;
  system_id?: string;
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
  system_id?: string;
}

export interface RegisterPayload {
  username: string;
  email: string;
  password: string;
  first_name?: string;
  last_name?: string;
  role: UserRole;
  system_id?: string;
}

export interface GeoLocation {
  country: string;
  country_code: string;
  city: string;
  lat: number;
  lng: number;
}

export interface AttackLog {
  id: string;
  event_id: string;
  timestamp: string;
  source_ip: string;
  target_endpoint: string;
  target_port: number;
  attack_type: AttackType;
  severity: Severity;
  payload_snippet: string;
  http_method: string;
  status_code: number;
  geo?: GeoLocation;
  system_id?: string;
  owner_username?: string;
  classified: boolean;
  incident_id: string | null;
}

export interface UserAttackLog extends AttackLog {
  condition: LogCondition;
  condition_label: string;
  incident_status: IncidentStatus | null;
  incident_title: string | null;
  assigned_analyst: string | null;
  resolution_notes: string;
  resolved_at: string | null;
  remediation_summary: string | null;
}

export interface PaginatedUserLogs {
  count: number;
  page: number;
  page_size: number;
  system_id: string;
  results: UserAttackLog[];
}

export interface UserIncidentItem {
  id: string;
  title: string;
  attack_type: AttackType;
  severity: Severity;
  status: IncidentStatus;
  source_ip: string | null;
  system_id: string;
  event_count: number;
  detected_at: string;
  acknowledged_at: string | null;
  resolved_at: string | null;
  assigned_to_username: string | null;
  resolved_by_username?: string | null;
  reopen_count?: number;
  resolved_count?: number;
  resolution_notes: string;
  remediation: {
    owasp_category: string;
    mitre_technique: string;
    summary: string;
    immediate_steps: string[];
  } | null;
}

export interface UserActivitySummary {
  username: string;
  system_id: string;
  total_logs: number;
  escalated_logs: number;
  monitored_logs: number;
  condition_breakdown: Record<LogCondition, number>;
  severity_breakdown: Record<Severity, number>;
  attack_type_breakdown: Record<string, number>;
  incidents: {
    total: number;
    open: number;
    in_progress: number;
    resolved: number;
    active: number;
    solved_percentage: number;
    has_incidents: boolean;
  };
  latest_incidents: UserIncidentItem[];
  recent_logs: UserAttackLog[];
}

export interface ChatbotReply {
  reply: string;
  intent: string;
  metrics: {
    system_id: string;
    total_logs: number;
    monitored_logs: number;
    escalated_logs: number;
    incidents_total: number;
    incidents_open: number;
    incidents_in_progress: number;
    incidents_resolved: number;
    solved_percentage: number;
  };
  suggestions: string[];
}

export interface PaginatedLogs {
  count: number;
  page: number;
  page_size: number;
  results: AttackLog[];
}

export interface DetectionRule {
  id: string;
  name: string;
  attack_type: AttackType | "ANY";
  threshold_count: number;
  window_seconds: number;
  severity: Severity;
  is_enabled: boolean;
  cooldown_seconds: number;
  created_by: string | null;
  created_by_username: string | null;
  created_at: string;
  updated_at: string;
}

export interface CreateRulePayload {
  name: string;
  attack_type: AttackType | "ANY";
  threshold_count: number;
  window_seconds: number;
  severity: Severity;
  is_enabled: boolean;
  cooldown_seconds: number;
}

export interface RemediationPlaybook {
  id: string;
  attack_type: AttackType;
  owasp_category: string;
  mitre_technique: string;
  summary: string;
  immediate_steps: string[];
  long_term_fixes: string[];
}

export interface IncidentAuditLog {
  id: string;
  actor: string | null;
  actor_username: string;
  action: "CREATED" | "ASSIGNED" | "STATUS_CHANGED" | "REOPENED" | "COMMENT_ADDED" | "ESCALATED";
  details: Record<string, unknown>;
  created_at: string;
}

export interface Incident {
  id: string;
  title: string;
  description: string;
  attack_type: AttackType;
  severity: Severity;
  status: IncidentStatus;
  source_ip: string | null;
  system_id?: string;
  affected_user?: string | null;
  affected_user_username?: string | null;
  rule: string | null;
  rule_name: string | null;
  assigned_to: string | null;
  assigned_to_username: string | null;
  resolved_by?: string | null;
  resolved_by_username?: string | null;
  reopened_by?: string | null;
  reopened_by_username?: string | null;
  event_count: number;
  detected_at: string;
  acknowledged_at: string | null;
  resolved_at: string | null;
  last_reopened_at?: string | null;
  resolution_notes?: string;
  reopen_count: number;
  resolved_count: number;
  time_to_detect_seconds?: number | null;
  time_to_resolve_seconds?: number | null;
  audit_logs?: IncidentAuditLog[];
}

export interface IncidentDetail extends Incident {
  sample_log_ids: string[];
  resolution_notes: string;
  remediation: RemediationPlaybook | null;
  audit_logs: IncidentAuditLog[];
  correlated_logs: AttackLog[];
}

export interface UpdateIncidentPayload {
  status?: IncidentStatus;
  assigned_to?: string | null;
  resolution_notes?: string;
  comment?: string;
}

export interface AnalyticsSummary {
  active_incidents: number;
  open_incidents: number;
  in_progress_incidents: number;
  resolved_incidents: number;
  total_incidents: number;
  events_per_minute: number;
  total_logs: number;
  mttd_seconds: number;
  mttr_seconds: number;
  severity_breakdown: Record<Severity, number>;
  attack_type_breakdown: Record<string, number>;
  updated_at: string;
}

export interface TrendBucket {
  bucket: string;
  XSS: number;
  SQLI: number;
  PORT_SCAN: number;
  BRUTE_FORCE: number;
  total: number;
}

export interface TopAttackerIP {
  source_ip: string;
  count: number;
  geo: Partial<GeoLocation>;
  attack_types: AttackType[];
  last_seen: string;
}

export interface GeoDistributionPoint extends GeoLocation {
  count: number;
  attack_types: AttackType[];
}

export interface AnalystActivity {
  id: string;
  username: string;
  role: UserRole;
  claimed_count: number;
  in_progress_count: number;
  resolved_count: number;
  avg_mttr_seconds: number;
}

export interface SimulatorState {
  mode: SimulatorMode;
  attack_type: AttackType | null;
  burst_events_ingested?: number;
}

export interface AnomalySpikeEvent {
  current_rate: number;
  baseline_mean: number;
  std_dev: number;
  z_score: number;
  threshold: number;
  timestamp: string;
}
