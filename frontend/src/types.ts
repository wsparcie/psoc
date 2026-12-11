export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type FindingStatus =
  | "new"
  | "confirmed"
  | "false_positive"
  | "accepted"
  | "fixed"
  | "reopened";

export type ScopeKind = "allow" | "deny";

export type AssetKind = "domain" | "host" | "url" | "service";

export type JobStatus =
  | "pending"
  | "running"
  | "completed"
  | "failed"
  | "cancelled";

export interface Asset {
  id: number;
  kind: string;
  value: string;
  technologies: string[];
}

export interface HistoryEntry {
  id: number;
  old_status: FindingStatus | null;
  new_status: FindingStatus;
  note: string | null;
  created_at: string | null;
}

export interface Finding {
  id: number;
  fingerprint: string;
  asset_id: number | null;
  title: string;
  severity: Severity;
  cve: string | null;
  epss: number | null;
  kev: boolean;
  location: string | null;
  reproduction: string | null;
  impact: string | null;
  remediation: string | null;
  status: FindingStatus;
  created_at: string | null;
  updated_at: string | null;
  asset: Asset | null;
  history?: HistoryEntry[];
}

export interface Stats {
  total: number;
  by_severity: Record<string, number>;
  by_status: Record<string, number>;
}

export interface ScopeEntry {
  id: number;
  kind: ScopeKind;
  value: string;
  created_at: string | null;
}

export interface Job {
  id: number;
  tool: string;
  target: string;
  params: Record<string, unknown>;
  status: JobStatus;
  timeout_seconds: number;
  cancel_requested: boolean;
  error: string | null;
  created_at: string | null;
  started_at: string | null;
  finished_at: string | null;
}

export interface JobLog {
  id: number;
  stream: string;
  message: string;
  created_at: string | null;
}

export interface Schedule {
  id: number;
  seed: string;
  interval_seconds: number;
  enabled: boolean;
  last_run_at: string | null;
  created_at: string | null;
}

export interface PipelineDiff {
  new: string[];
  reopened: string[];
  fixed: string[];
  counts: { new: number; reopened: number; fixed: number };
}

export interface Cve {
  id: number;
  cve_id: string;
  description: string | null;
  cvss_score: number | null;
  severity: Severity | null;
  published: string | null;
  modified: string | null;
  kev: boolean;
  kev_due_date: string | null;
  epss: number | null;
  epss_percentile: number | null;
}

export interface CveMatch {
  matched: number;
  by_priority: Record<string, number>;
  matches: Array<Record<string, unknown>>;
}

export interface Alert {
  id: number;
  source: string;
  external_id: string;
  rule_id: string | null;
  title: string | null;
  description: string | null;
  severity: Severity;
  host: string | null;
  source_ip: string | null;
  dest_ip: string | null;
  mitre: string[];
  asset_id: number | null;
  event_time: string | null;
  ingested_at: string | null;
}

export interface RiskRow {
  host: string;
  score: number;
  alerts: number;
  findings: number;
  level: string;
}

export interface Detection {
  id: number;
  name: string;
  technique_id: string;
  description: string | null;
  safe: boolean;
  last_run: {
    detected: boolean;
    ran_at: string | null;
    approved_by: string | null;
  } | null;
}

export interface DetectionRun {
  id: number;
  test_id: number;
  technique_id: string;
  detected: boolean;
  alert_id: number | null;
  ran_at: string | null;
}

export interface FindingDraft {
  id: number;
  finding_id: number;
  impact: string | null;
  reproduction: string | null;
  remediation: string | null;
  model: string | null;
  accepted: boolean;
  created_at: string | null;
}

export interface VerificationStep {
  id: number;
  run_id: number;
  tool: string;
  target: string;
  approved: boolean;
  executed: boolean;
  result: string | null;
}

export interface VerificationRun {
  id: number;
  finding_id: number;
  status: string;
  steps: VerificationStep[];
}

export interface Remediation {
  id: number;
  finding_id: number;
  branch: string;
  pr_url: string | null;
  status: string;
  retest_result: string | null;
  created_at: string | null;
}

export interface IntelResult {
  provider: string;
  target: string;
  ports: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export type PlanStatus =
  | "planning"
  | "awaiting_approval"
  | "completed"
  | "failed"
  | "stopped";

export interface PlanStep {
  id: number;
  position: number;
  tool: string;
  target: string;
  rationale: string | null;
  approved: boolean;
  executed: boolean;
  observation: string | null;
  created_at: string | null;
}

export interface PlanRun {
  id: number;
  target: string;
  goal: string | null;
  status: PlanStatus;
  max_steps: number;
  steps: PlanStep[];
  created_at: string | null;
  updated_at: string | null;
}

export interface GraphNode {
  id: string;
  type: string;
  label: string;
  data: Record<string, unknown>;
}

export interface GraphEdge {
  source: string;
  target: string;
  type: string;
}

export interface Graph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  counts: { nodes: number; edges: number; by_type: Record<string, number> };
}

export interface PocStep {
  id: string;
  kind: string;
  description: string;
  command: string;
}

export interface PocPlan {
  finding_id: number;
  title: string;
  cve: string | null;
  target: string | null;
  auto_verifiable: boolean;
  recommended_tool: string | null;
  allowed_tools: string[];
  steps: PocStep[];
  references: string[];
  note: string;
}

export interface ApiEndpoint {
  method: string;
  path: string;
}

export interface ApiDiscoverResult {
  target: string;
  base_url: string;
  openapi:
    | {
        url: string;
        title: string | null;
        version: string | null;
        spec_version: string | null;
        endpoints: ApiEndpoint[];
      }
    | null;
  graphql: { url: string; introspection: boolean } | null;
  endpoints: ApiEndpoint[];
  findings_created: number;
}

export interface OpenapiProbeResult {
  target: string;
  base_url: string;
  requests: Array<{
    method: string;
    path: string;
    url: string;
    status: number;
    finding?: string;
  }>;
  findings_created: number;
}

export interface JwtAnalysis {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  findings: Array<{
    id: string;
    severity: string;
    title: string;
    detail: string;
  }>;
}

export interface FuzzResult {
  target: string;
  base_url: string;
  results: Array<{
    path: string;
    url: string;
    status: number;
    exposed?: boolean;
    protected?: boolean;
    server_error?: boolean;
  }>;
  findings_created: number;
}

export interface CurrentUser {
  username: string | null;
  role: string;
  user_id: number | null;
}

export interface AppUser {
  id: number;
  username: string;
  role: string;
  active: boolean;
  provider: string;
  email: string | null;
  display_name: string | null;
  created_at: string | null;
  last_login_at: string | null;
}

export interface AuditEntry {
  id: number;
  action: string;
  actor: string;
  target: string | null;
  detail: Record<string, unknown> | null;
  ip: string | null;
  created_at: string | null;
}

export interface AuditPage {
  items: AuditEntry[];
  total: number;
  limit: number;
  offset: number;
}

export interface SavedView {
  id: number;
  name: string;
  page: string;
  params: Record<string, unknown>;
  created_by: string;
  created_at: string | null;
}

export interface ReportSchedule {
  id: number;
  name: string;
  format: string;
  recipients: string[];
  interval_seconds: number;
  enabled: boolean;
  last_run_at: string | null;
  created_at: string | null;
}

export interface ReportRun {
  id: number;
  schedule_id: number | null;
  format: string;
  recipients: string[];
  status: string;
  error: string | null;
  sent_at: string | null;
}
