import type { Finding, FindingStatus, ScopeEntry, ScopeKind, Stats } from "./types";

export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const response = await fetch(path, {
    credentials: "include",
    headers: { "Content-Type": "application/json", ...(options.headers ?? {}) },
    ...options,
  });

  if (response.status === 204) {
    return undefined as T;
  }

  const text = await response.text();
  const data = text ? JSON.parse(text) : undefined;

  if (!response.ok) {
    const detail = data?.detail ?? response.statusText;
    throw new ApiError(
      response.status,
      typeof detail === "string" ? detail : "request failed",
    );
  }

  return data as T;
}

export const api = {
  login: (username: string, password: string) =>
    request<{ username: string }>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  logout: () => request<void>("/auth/logout", { method: "POST" }),
  me: () => request<{ username: string | null }>("/auth/me"),

  stats: () => request<Stats>("/findings/stats"),
  findings: (params: Record<string, string> = {}) =>
    request<Finding[]>(`/findings?${new URLSearchParams(params).toString()}`),
  finding: (id: string) => request<Finding>(`/findings/${id}`),
  changeStatus: (id: string, status: FindingStatus, note?: string) =>
    request<Finding>(`/findings/${id}/status`, {
      method: "POST",
      body: JSON.stringify({ status, note }),
    }),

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
};
