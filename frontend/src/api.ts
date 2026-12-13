import type {
  Alert,
  ApiDiscoverResult,
  AppUser,
  AuditPage,
  Cve,
  CveMatch,
  CurrentUser,
  Detection,
  DetectionRun,
  Finding,
  FindingDraft,
  FindingStatus,
  FuzzResult,
  Graph,
  IntelResult,
  Job,
  JobLog,
  JwtAnalysis,
  OpenapiProbeResult,
  PipelineDiff,
  ReportRun,
  ReportSchedule,
  PlanRun,
  PocPlan,
  Remediation,
  RiskRow,
  SavedView,
  Schedule,
  ScopeEntry,
  ScopeKind,
  Stats,
  VerificationRun,
  VerificationStep,
} from "./types";

export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export const UNAUTHORIZED_EVENT = "soc:unauthorized";

function query(params: Record<string, string | number | boolean | undefined>) {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === "") continue;
    search.set(key, String(value));
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : "";
}

async function request<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const response = await fetch(path, {
    credentials: "include",
    headers: { "Content-Type": "application/json", ...(options.headers ?? {}) },
    ...options,
  });

  if (response.status === 401 && path !== "/auth/login" && path !== "/auth/me") {
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT));
  }

  if (response.status === 204) {
    return undefined as T;
  }

  const text = await response.text();
  let data: unknown;
  try {
    data = text ? JSON.parse(text) : undefined;
  } catch {
    data = text;
  }

  if (!response.ok) {
    const detail = (data as { detail?: unknown } | undefined)?.detail;
    throw new ApiError(
      response.status,
      typeof detail === "string"
        ? detail
        : typeof data === "string" && data
          ? data
          : response.statusText || "request failed",
    );
  }

  return data as T;
}

async function download(path: string, filename: string) {
  const response = await fetch(path, { credentials: "include" });
  if (!response.ok) {
    throw new ApiError(response.status, `download failed (${response.status})`);
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

async function downloadText(path: string): Promise<string> {
  const response = await fetch(path, { credentials: "include" });
  if (!response.ok) {
    throw new ApiError(response.status, `request failed (${response.status})`);
  }
  return response.text();
}

type Json = Record<string, unknown>;

export const api = {
  // auth
  login: (username: string, password: string) =>
    request<{ username: string }>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  logout: () => request<void>("/auth/logout", { method: "POST" }),
  me: () => request<CurrentUser>("/auth/me"),

  // findings
  stats: () => request<Stats>("/findings/stats"),
  findings: (params: Record<string, string | number | boolean | undefined> = {}) =>
    request<Finding[]>(`/findings${query(params)}`),
  finding: (id: string | number) => request<Finding>(`/findings/${id}`),
  changeStatus: (id: string | number, status: FindingStatus, note?: string) =>
    request<Finding>(`/findings/${id}/status`, {
      method: "POST",
      body: JSON.stringify({ status, note }),
    }),
  importFinding: (payload: Json) =>
    request<Finding>("/findings/import", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  // agents
  triage: (id: number) =>
    request<FindingDraft>(`/findings/${id}/triage`, { method: "POST" }),
  drafts: (id: number) =>
    request<FindingDraft[]>(`/findings/${id}/drafts`),
  acceptDraft: (draftId: number) =>
    request<{ draft_id: number; finding_id: number; accepted: boolean }>(
      `/drafts/${draftId}/accept`,
      { method: "POST" },
    ),
  startVerification: (id: number) =>
    request<VerificationRun>(`/findings/${id}/verification`, { method: "POST" }),
  verification: (runId: number) =>
    request<VerificationRun>(`/verification/${runId}`),
  approveStep: (stepId: number) =>
    request<VerificationStep>(`/verification/steps/${stepId}/approve`, {
      method: "POST",
    }),
  executeStep: (stepId: number) =>
    request<VerificationStep>(`/verification/steps/${stepId}/execute`, {
      method: "POST",
    }),
  startRemediation: (id: number, patch: string, title?: string) =>
    request<Remediation>(`/findings/${id}/remediation`, {
      method: "POST",
      body: JSON.stringify({ patch, title }),
    }),
  markMerged: (remediationId: number) =>
    request<Remediation>(`/remediations/${remediationId}/merged`, {
      method: "POST",
    }),
  retest: (remediationId: number) =>
    request<Remediation>(`/remediations/${remediationId}/retest`, {
      method: "POST",
    }),

  // scope
  scope: () => request<ScopeEntry[]>("/scope"),
  addScope: (kind: ScopeKind, value: string) =>
    request<ScopeEntry>("/scope", {
      method: "POST",
      body: JSON.stringify({ kind, value }),
    }),
  deleteScope: (id: number) =>
    request<void>(`/scope/${id}`, { method: "DELETE" }),
  checkScope: (target: string) =>
    request<{ target: string; host: string }>("/scope/check", {
      method: "POST",
      body: JSON.stringify({ target }),
    }),

  // jobs
  jobs: (params: Record<string, string | number | boolean | undefined> = {}) =>
    request<Job[]>(`/jobs${query(params)}`),
  job: (id: string | number) => request<Job>(`/jobs/${id}`),
  createJob: (payload: {
    tool: string;
    target: string;
    params?: Json;
    timeout_seconds?: number;
  }) =>
    request<Job>("/jobs", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  jobLogs: (id: string | number) => request<JobLog[]>(`/jobs/${id}/logs`),
  cancelJob: (id: number) =>
    request<Job>(`/jobs/${id}/cancel`, { method: "POST" }),

  // pipeline + schedules
  runPipeline: (seed: string) =>
    request<PipelineDiff>("/pipeline/run", {
      method: "POST",
      body: JSON.stringify({ seed }),
    }),
  schedules: () => request<Schedule[]>("/schedules"),
  createSchedule: (seed: string, intervalSeconds: number) =>
    request<Schedule>("/schedules", {
      method: "POST",
      body: JSON.stringify({ seed, interval_seconds: intervalSeconds }),
    }),
  deleteSchedule: (id: number) =>
    request<void>(`/schedules/${id}`, { method: "DELETE" }),

  // CVE library
  cves: (params: Record<string, string | number | boolean | undefined> = {}) =>
    request<Cve[]>(`/cves${query(params)}`),
  cve: (cveId: string) => request<Cve>(`/cves/${cveId}`),
  matchCves: () => request<CveMatch>("/cves/match", { method: "POST" }),

  // SOC
  alerts: (params: Record<string, string | number | boolean | undefined> = {}) =>
    request<Alert[]>(`/alerts${query(params)}`),
  ingestWazuh: (alerts: unknown[]) =>
    request<{ ingested: number }>("/alerts/ingest/wazuh", {
      method: "POST",
      body: JSON.stringify({ alerts }),
    }),
  ingestSuricata: (alerts: unknown[]) =>
    request<{ ingested: number }>("/alerts/ingest/suricata", {
      method: "POST",
      body: JSON.stringify({ alerts }),
    }),
  risk: () => request<RiskRow[]>("/risk"),
  detections: () => request<Detection[]>("/detections"),
  createDetection: (payload: {
    name: string;
    technique_id: string;
    description?: string;
    safe: boolean;
  }) =>
    request<Detection>("/detections", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  runDetection: (id: number, approved: boolean) =>
    request<DetectionRun>(`/detections/${id}/run`, {
      method: "POST",
      body: JSON.stringify({ approved }),
    }),

  // intel
  intel: (provider: string, target: string) =>
    request<IntelResult>(`/intel/${provider}`, {
      method: "POST",
      body: JSON.stringify({ target }),
    }),

  // lab
  importBloodhound: (nodes: unknown[]) =>
    request<{ imported: number }>("/ad/import/bloodhound", {
      method: "POST",
      body: JSON.stringify({ nodes }),
    }),
  importPingcastle: (rules: unknown[]) =>
    request<{ imported: number }>("/ad/import/pingcastle", {
      method: "POST",
      body: JSON.stringify({ rules }),
    }),
  passwordAudit: (target: string, hashes: string[], approved: boolean) =>
    request<{ id: number; status: string; cracked: number }>("/password-audit", {
      method: "POST",
      body: JSON.stringify({ target, hashes, approved }),
    }),
  importWifi: (networks: unknown[]) =>
    request<Record<string, number>>("/wifi/import", {
      method: "POST",
      body: JSON.stringify({ networks }),
    }),
  importCapa: (report: Json) =>
    request<{ imported: number }>("/binary/import/capa", {
      method: "POST",
      body: JSON.stringify({ report }),
    }),
  importYara: (matches: unknown[]) =>
    request<{ imported: number }>("/binary/import/yara", {
      method: "POST",
      body: JSON.stringify({ matches }),
    }),

  // planner
  plans: () => request<PlanRun[]>("/plans"),
  plan: (id: number) => request<PlanRun>(`/plans/${id}`),
  createPlan: (target: string, goal: string | undefined, maxSteps: number) =>
    request<PlanRun>("/plans", {
      method: "POST",
      body: JSON.stringify({ target, goal, max_steps: maxSteps }),
    }),
  approvePlanStep: (runId: number, stepId: number) =>
    request<PlanRun>(`/plans/${runId}/steps/${stepId}/approve`, {
      method: "POST",
    }),
  advancePlan: (runId: number) =>
    request<PlanRun>(`/plans/${runId}/advance`, { method: "POST" }),
  stopPlan: (runId: number) =>
    request<PlanRun>(`/plans/${runId}/stop`, { method: "POST" }),

  // API scanning
  discoverApi: (target: string, bearerToken?: string) =>
    request<ApiDiscoverResult>("/api/discover", {
      method: "POST",
      body: JSON.stringify({
        target,
        ...(bearerToken ? { bearer_token: bearerToken } : {}),
      }),
    }),
  importOpenapi: (target: string, document: Record<string, unknown>) =>
    request<ApiDiscoverResult>("/api/openapi/import", {
      method: "POST",
      body: JSON.stringify({ target, document }),
    }),
  probeOpenapi: (
    target: string,
    document: Record<string, unknown>,
    approved: boolean,
    bearerToken?: string,
  ) =>
    request<OpenapiProbeResult>("/api/openapi/probe", {
      method: "POST",
      body: JSON.stringify({
        target,
        document,
        approved,
        ...(bearerToken ? { bearer_token: bearerToken } : {}),
      }),
    }),
  analyzeJwt: (token: string) =>
    request<JwtAnalysis>("/api/jwt/analyze", {
      method: "POST",
      body: JSON.stringify({ token }),
    }),
  fuzzApi: (target: string, approved: boolean) =>
    request<FuzzResult>("/api/fuzz", {
      method: "POST",
      body: JSON.stringify({ target, approved }),
    }),

  // insights
  graph: () => request<Graph>("/graph"),
  poc: (findingId: number) => request<PocPlan>(`/findings/${findingId}/poc`),
  verifyPoc: (findingId: number) =>
    request<VerificationRun>(`/findings/${findingId}/poc/verify`, {
      method: "POST",
    }),

  // users (admin)
  users: () => request<AppUser[]>("/users"),
  createUser: (payload: {
    username: string;
    password: string;
    role: string;
    email?: string;
  }) =>
    request<AppUser>("/users", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  updateUser: (
    id: number,
    payload: { role?: string; active?: boolean; password?: string; email?: string },
  ) =>
    request<AppUser>(`/users/${id}`, {
      method: "PUT",
      body: JSON.stringify(payload),
    }),
  deleteUser: (id: number) =>
    request<void>(`/users/${id}`, { method: "DELETE" }),

  // saved views
  views: (page: string) => request<SavedView[]>(`/views?page=${encodeURIComponent(page)}`),
  createView: (name: string, page: string, params: Record<string, unknown>) =>
    request<SavedView>("/views", {
      method: "POST",
      body: JSON.stringify({ name, page, params }),
    }),
  deleteView: (id: number) =>
    request<void>(`/views/${id}`, { method: "DELETE" }),

  // audit (admin)
  audit: (params: Record<string, string | number | boolean | undefined> = {}) =>
    request<AuditPage>(`/audit${query(params)}`),

  // report schedules
  reportSchedules: () => request<ReportSchedule[]>("/report-schedules"),
  createReportSchedule: (payload: {
    name: string;
    format: string;
    recipients: string[];
    interval_seconds: number;
  }) =>
    request<ReportSchedule>("/report-schedules", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  deleteReportSchedule: (id: number) =>
    request<void>(`/report-schedules/${id}`, { method: "DELETE" }),
  runReportSchedule: (id: number) =>
    request<ReportRun>(`/report-schedules/${id}/run`, { method: "POST" }),
  reportRuns: () => request<ReportRun[]>("/report-runs"),

  // reports
  downloadMarkdown: () => download("/reports/findings.md", "findings.md"),
  downloadPdf: () => download("/reports/findings.pdf", "findings.pdf"),
  previewMarkdown: () => downloadText("/reports/findings.md"),

  // stage 8: enrichment
  investigateAlert: (id: number) =>
    request<{ alert_id: number; investigation: Record<string, unknown> }>(
      `/alerts/${id}/investigate`,
      { method: "POST" },
    ),

  // stage 9: threat analysis
  killchains: (params: { window_hours?: number; min_events?: number } = {}) =>
    request<unknown[]>(`/killchain${query(params as Record<string, string | number | boolean | undefined>)}`),

  lateral: (params: { window_minutes?: number; min_hosts?: number } = {}) =>
    request<unknown[]>(`/lateral${query(params as Record<string, string | number | boolean | undefined>)}`),

  hunt: () => request<Record<string, unknown>>("/hunt"),

  canaries: () => request<unknown[]>("/canary"),
  createCanary: (payload: { name: string; kind: string; description?: string; owner?: string }) =>
    request<unknown>("/canary", { method: "POST", body: JSON.stringify(payload) }),
  triggerCanary: (tokenId: string) =>
    request<unknown>(`/canary/${tokenId}/trigger`, { method: "POST" }),

  checkIocs: (values: string[]) =>
    request<{ matches: Record<string, unknown[]>; checked: number }>(
      "/ioc/check",
      { method: "POST", body: JSON.stringify({ values }) },
    ),

  // asset list (for topology map)
  assets: () => request<unknown[]>("/assets"),
};
