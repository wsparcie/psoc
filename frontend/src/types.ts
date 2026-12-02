export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type FindingStatus =
  | "new"
  | "confirmed"
  | "false_positive"
  | "accepted"
  | "fixed"
  | "reopened";

export type ScopeKind = "allow" | "deny";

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
