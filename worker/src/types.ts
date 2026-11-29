import { z } from "zod";

export const Severity = z.enum(["info", "low", "medium", "high", "critical"]);
export type Severity = z.infer<typeof Severity>;

export const Scanner = z.enum(["semgrep", "gitleaks", "osv", "checkov"]);
export type Scanner = z.infer<typeof Scanner>;

/** A finding as sent by the VS Code extension (scanner output, normalized and redacted). */
export const IncomingFinding = z.object({
  scanner: Scanner,
  ruleId: z.string().min(1).max(200),
  filePath: z.string().min(1).max(500),
  startLine: z.number().int().positive(),
  endLine: z.number().int().positive(),
  snippet: z.string().max(4000),
  message: z.string().max(2000),
  severity: z.string().max(20),
});
export type IncomingFinding = z.infer<typeof IncomingFinding>;

export const CreateScanBody = z.object({
  repo: z.string().min(1).max(200),
  commitSha: z.string().max(64).optional(),
  findings: z.array(IncomingFinding).max(500),
});

export const DecisionBody = z.object({
  decision: z.enum(["approve", "reject"]),
  reason: z.string().max(1000).optional(),
});

export type Role = "developer" | "analyst" | "admin";
export interface User {
  email: string;
  role: Role;
  via: "access" | "api_key" | "dev";
  keyId?: string;
}

export const CreateKeyBody = z.object({
  name: z.string().trim().min(1).max(60),
  expiresInDays: z.number().int().min(1).max(365).nullable().optional(),
});

export const UpdateUserBody = z.object({ role: z.enum(["developer", "analyst", "admin"]) });

export interface FindingRow {
  id: string;
  scan_id: string;
  scanner: Scanner;
  rule_id: string;
  file_path: string;
  start_line: number;
  end_line: number;
  snippet: string;
  scanner_message: string;
  scanner_severity: string;
  agent: string | null;
  severity: Severity | null;
  cwe: string | null;
  explanation: string | null;
  fixed_snippet: string | null;
  analysed_by: string | null;
  status: "pending" | "analysed" | "approved" | "rejected" | "deferred";
}

/** Which specialist agent handles which scanner's findings. */
export const AGENT_FOR_SCANNER: Record<Scanner, string> = {
  semgrep: "code-vulnerability-agent",
  gitleaks: "secrets-agent",
  osv: "dependency-triage-agent",
  checkov: "iac-agent",
};
