// Typed client for the SecuriPulse FastAPI backend.

export const API_URL = (process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000").replace(/\/$/, "");

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export interface Snippet { stack: string; label: string; language: string; code: string }

export interface Remediation {
  source: "knowledge-base" | "gemini";
  summary: string;
  business_impact: string;
  steps: string[];
  snippets: Snippet[];
  detected_stack?: string | null;
  references?: string[];
  verification?: string;
  confidence_note?: string;
  model?: string;
  note?: string;
  rejected_snippets?: number;
}

export interface Finding {
  id: number;
  check_id: string;
  fingerprint: string;
  title: string;
  severity: Severity;
  cvss_score: number;
  cvss_vector: string | null;
  category: string;
  cwe: string;
  url: string;
  parameter: string | null;
  description: string;
  evidence: string;
  request: string | null;
  confidence: string;
  remediation: Remediation;
  kb_remediation: Remediation;
  has_ai: boolean;
}

export interface Summary {
  score: number | null;
  grade: string | null;
  risk_level: string | null;
  max_cvss: number | null;
  counts: Partial<Record<Severity, number>>;
  total: number;
}

export interface Scan {
  id: string;
  target: string;
  host: string;
  status: "queued" | "running" | "completed" | "partial" | "failed" | "cancelled";
  created_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  summary: Summary;
  technologies: Record<string, string>;
  stats: Record<string, number>;
  options: Record<string, unknown>;
  scope: { method?: string; reason?: string; is_lab?: boolean; addresses?: string[] };
  error: string | null;
  findings?: Finding[];
  log?: string[];
  live?: boolean;
}

export interface Verification {
  host: string;
  token: string;
  file: { path: string; content: string; example: string };
  dns: { type: string; name: string; value: string };
}

export interface ScopeResult {
  allowed: boolean;
  target: string;
  host: string;
  reason: string;
  method: string;
  is_lab: boolean;
  addresses: string[];
  verification?: Verification;
}

export interface Stats {
  total_scans: number;
  completed_scans: number;
  average_score: number | null;
  severity_totals: Record<Severity, number>;
  top_findings: { title: string; count: number }[];
  denied_requests: number;
  hosts: number;
}

export interface Health {
  status: string;
  version: string;
  ai_enabled: boolean;
  ai_model: string | null;
  lab_mode: boolean;
}

export interface AuditEntry {
  id: number;
  ts: string;
  action: string;
  target: string | null;
  client: string | null;
  authorized_confirmed: boolean;
  outcome: string;
  detail: string | null;
  scan_id: string | null;
}

export interface CompareResult {
  a: Scan;
  b: Scan;
  new: Finding[];
  fixed: Finding[];
  persisting: Finding[];
  score_delta: number;
}

export class ApiError extends Error {
  constructor(public status: number, message: string, public detail?: unknown) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${API_URL}${path}`, {
      ...init,
      headers: { "Content-Type": "application/json", ...(init?.headers || {}) },
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, `Cannot reach the SecuriPulse API at ${API_URL}. Is the backend running?`);
  }
  if (!res.ok) {
    let detail: unknown = undefined;
    let message = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      detail = body.detail;
      if (typeof body.detail === "string") message = body.detail;
      else if (body.detail?.message) message = body.detail.message;
      else if (Array.isArray(body.detail)) message = body.detail.map((d: { msg: string }) => d.msg).join("; ");
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, message, detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => request<Health>("/api/health"),
  stats: () => request<Stats>("/api/stats"),
  scans: (limit = 100) => request<Scan[]>(`/api/scans?limit=${limit}`),
  scan: (id: string) => request<Scan>(`/api/scans/${id}`),
  checkScope: (target: string) =>
    request<ScopeResult>("/api/scope/check", { method: "POST", body: JSON.stringify({ target }) }),
  startScan: (target: string, authorized: boolean, options: Record<string, unknown>) =>
    request<{ id: string; status: string; target: string }>("/api/scans", {
      method: "POST",
      body: JSON.stringify({ target, authorized, options }),
    }),
  cancel: (id: string) => request<{ status: string }>(`/api/scans/${id}/cancel`, { method: "POST" }),
  remove: (id: string) => request<{ deleted: string }>(`/api/scans/${id}`, { method: "DELETE" }),
  ai: (findingId: number, refresh = false) =>
    request<Remediation>(`/api/findings/${findingId}/ai${refresh ? "?refresh=true" : ""}`, { method: "POST" }),
  compare: (a: string, b: string) => request<CompareResult>(`/api/compare?a=${a}&b=${b}`),
  audit: (limit = 200) => request<AuditEntry[]>(`/api/audit?limit=${limit}`),
  pdfUrl: (id: string) => `${API_URL}/api/scans/${id}/report.pdf`,
  jsonUrl: (id: string) => `${API_URL}/api/scans/${id}/report.json`,
  eventsUrl: (id: string) => `${API_URL}/api/scans/${id}/events`,
};

export const SEV_STYLE: Record<Severity, { color: string; bg: string; ring: string; label: string }> = {
  critical: { color: "#ff4d6d", bg: "bg-[#ff4d6d]/15", ring: "ring-[#ff4d6d]/40", label: "Critical" },
  high: { color: "#ff8c42", bg: "bg-[#ff8c42]/15", ring: "ring-[#ff8c42]/40", label: "High" },
  medium: { color: "#ffd166", bg: "bg-[#ffd166]/15", ring: "ring-[#ffd166]/40", label: "Medium" },
  low: { color: "#4cc9f0", bg: "bg-[#4cc9f0]/15", ring: "ring-[#4cc9f0]/40", label: "Low" },
  info: { color: "#8b95a7", bg: "bg-[#8b95a7]/15", ring: "ring-[#8b95a7]/40", label: "Info" },
};

export function gradeColor(grade?: string | null): string {
  switch (grade) {
    case "A": return "#2ee6a6";
    case "B": return "#7bd389";
    case "C": return "#ffd166";
    case "D": return "#ff8c42";
    default: return "#ff4d6d";
  }
}

export function fmtDate(iso?: string | null): string {
  if (!iso) return "-";
  const d = new Date(iso.endsWith("Z") || iso.includes("+") ? iso : iso + "Z");
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function duration(scan: Scan): string {
  const s = scan.stats?.duration_seconds;
  return typeof s === "number" ? `${s.toFixed(1)} s` : "-";
}
