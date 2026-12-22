// Thin client for the EdgeSOC API, reached through the dashboard's own /api route (same origin,
// so the Cloudflare Access session cookie authenticates every call).

export type Role = "developer" | "analyst" | "admin";
export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface Me {
  email: string;
  role: Role;
  via: string;
}
export interface ApiKey {
  id: string;
  name: string;
  prefix: string;
  created_at: string;
  last_used_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
}
export interface NewKey {
  id: string;
  name: string;
  key: string;
  expires_at: string | null;
}
export interface Usage {
  day: string;
  triage: number;
  deep: number;
  deepCap: number;
  models: { triage: string; deep: string };
}
export interface ScanSummary {
  id: string;
  repo: string;
  created_by: string;
  status: string;
  created_at: string;
  findings: number;
  serious: number | null;
  approved: number | null;
}
export interface Finding {
  id: string;
  scanner: string;
  rule_id: string;
  file_path: string;
  start_line: number;
  severity: Severity | null;
  cwe: string | null;
  explanation: string | null;
  scanner_message: string;
  fixed_snippet: string | null;
  analysed_by: string | null;
  agent: string | null;
  status: string;
  decided_by: string | null;
  decision_reason: string | null;
}
export interface Incident {
  id: string;
  title: string;
  source: string;
  severity: Severity;
  risk_score: number;
  summary: string;
  playbook: string | null;
  status: string;
  created_at: string;
}
export interface AuditEntry {
  seq: number;
  at: string;
  actor: string;
  action: string;
  subject: string;
  detail: string;
}
export interface UserRow {
  email: string;
  role: Role;
  created_at: string;
  last_login_at: string | null;
  active_keys: number;
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(`/api${path}`, {
    method,
    credentials: "same-origin",
    headers: body === undefined ? undefined : { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  // Access session expired: the response is a redirect/HTML login page instead of JSON.
  if (res.redirected || !(res.headers.get("content-type") ?? "").includes("json")) {
    if (res.status === 401 || res.status === 403 || res.redirected) throw new ApiError(401, "session expired");
  }
  const data = (await res.json().catch(() => ({}))) as { error?: string };
  if (!res.ok) throw new ApiError(res.status, data.error ?? `HTTP ${res.status}`);
  return data as T;
}

export const api = {
  me: () => call<Me>("GET", "/v1/me"),
  usage: () => call<Usage>("GET", "/v1/usage"),
  keys: () => call<{ keys: ApiKey[] }>("GET", "/v1/keys"),
  createKey: (name: string, expiresInDays: number | null) =>
    call<NewKey>("POST", "/v1/keys", { name, expiresInDays }),
  revokeKey: (id: string) => call<{ ok: boolean }>("DELETE", `/v1/keys/${encodeURIComponent(id)}`),
  scans: () => call<{ scans: ScanSummary[] }>("GET", "/v1/scans"),
  scan: (id: string) =>
    call<{ scan: ScanSummary; findings: Finding[] }>("GET", `/v1/scans/${encodeURIComponent(id)}`),
  incidents: () => call<{ incidents: Incident[] }>("GET", "/v1/incidents"),
  decideIncident: (id: string, decision: "approve" | "reject", reason?: string) =>
    call<{ ok: boolean; note?: string }>("POST", `/v1/incidents/${encodeURIComponent(id)}/decision`, {
      decision,
      reason,
    }),
  audit: (before?: number) => call<{ entries: AuditEntry[] }>("GET", `/v1/audit${before ? `?before=${before}` : ""}`),
  verifyAudit: () => call<{ ok: boolean; rows: number; brokenAt?: number }>("GET", "/v1/audit/verify"),
  users: () => call<{ users: UserRow[] }>("GET", "/v1/users"),
  setRole: (email: string, role: Role) =>
    call<{ ok: boolean }>("PATCH", `/v1/users/${encodeURIComponent(email)}`, { role }),
  seedKnowledge: () => call<{ ok: boolean; entries: number }>("POST", "/v1/knowledge/seed"),
};

/** Cloudflare Access sign-out: clears the Access session, then shows Access's logged-out page. */
export const SIGN_OUT_URL = "/cdn-cgi/access/logout";
