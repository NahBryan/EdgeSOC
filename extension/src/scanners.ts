import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import * as path from "node:path";
import { redact } from "../../worker/src/redact";
import type { IncomingFinding, Scanner } from "../../worker/src/types";

/**
 * Runs the local scanners (no network or AI needed) and normalizes their JSON output.
 * Every snippet and message is redacted on this machine before anything is sent to EdgeSOC.
 */

/** Consistent internal severity representation shared across all scanners. */
export type NormalizedSeverity = "critical" | "high" | "medium" | "low" | "info" | "unknown";

export interface ScanOutcome {
  findings: IncomingFinding[];
  skipped: { scanner: Scanner; reason: string }[];
}

interface ExecResult {
  stdout: string;
  missing: boolean;
  error?: string;
}

function run(cmd: string, args: string[], cwd: string): Promise<ExecResult> {
  return new Promise((resolve) => {
    execFile(cmd, args, { cwd, maxBuffer: 64 * 1024 * 1024, timeout: 10 * 60 * 1000, windowsHide: true }, (err, stdout, stderr) => {
      const e = err as (NodeJS.ErrnoException & { code?: string | number }) | null;
      if (e?.code === "ENOENT") return resolve({ stdout: "", missing: true });
      // Scanners exit non-zero when they *find* something; only treat empty stdout as a failure.
      if (e && !stdout.trim()) return resolve({ stdout: "", missing: false, error: (stderr || e.message).slice(0, 500) });
      resolve({ stdout, missing: false });
    });
  });
}

const MAX_SNIPPET_LINES = 40;

async function snippet(root: string, file: string, start: number, end: number): Promise<string> {
  try {
    const abs = path.isAbsolute(file) ? file : path.join(root, file);
    const lines = (await readFile(abs, "utf8")).split(/\r?\n/);
    const last = Math.min(end, start + MAX_SNIPPET_LINES - 1, lines.length);
    return redact(lines.slice(start - 1, last).join("\n"));
  } catch {
    return "";
  }
}

function rel(root: string, file: string): string {
  const abs = path.resolve(root, file);
  const relative = path.relative(path.resolve(root), abs);
  // Keep paths outside the workspace absolute, including paths on another drive.
  const result = relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative) ? abs : relative;
  return result.split(path.sep).join("/");
}

/** Map any scanner-specific severity string onto the consistent internal set.
 *  A scanner that provides no severity yields "unknown" (we never invent one).
 *  CRITICAL is preserved as critical and is never collapsed into HIGH. */
const SEVERITY_ALIASES: Record<string, NormalizedSeverity> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  info: "info",
  // Semgrep
  error: "high",
  warning: "medium",
  hint: "info",
};

export function normalizeSeverity(raw: string | undefined | null): NormalizedSeverity {
  if (typeof raw !== "string") return "unknown";
  const key = raw.trim().toLowerCase();
  return Object.hasOwn(SEVERITY_ALIASES, key) ? SEVERITY_ALIASES[key] : "unknown";
}

interface SemgrepResult {
  check_id: string;
  path: string;
  start: { line: number };
  end: { line: number };
  extra: { message: string; severity: string };
}

export function semgrepFinding(root: string, x: SemgrepResult, sourceSnippet: string): IncomingFinding {
  return {
    scanner: "semgrep",
    ruleId: x.check_id,
    filePath: rel(root, x.path),
    startLine: x.start.line,
    endLine: x.end.line,
    snippet: redact(sourceSnippet),
    message: redact(x.extra.message),
    severity: normalizeSeverity(x.extra.severity),
  };
}

async function semgrep(root: string): Promise<IncomingFinding[] | ExecResult> {
  // `--config auto` requires metrics to be on, so use explicit registry rulesets (same as CI).
  const r = await run(
    "semgrep",
    ["scan", "--config", "p/default", "--config", "p/secrets", "--json", "--quiet", "--metrics", "off",
     "--exclude", "node_modules", "--exclude", "dist", "."],
    root,
  );
  if (r.missing || r.error) return r;
  const data = JSON.parse(r.stdout) as { results: SemgrepResult[] };
  return Promise.all(
    data.results.map(async (x) => semgrepFinding(root, x, await snippet(root, x.path, x.start.line, x.end.line))),
  );
}

interface GitleaksResult {
  RuleID: string;
  File: string;
  StartLine: number;
  EndLine: number;
  Description: string;
}

export function gitleaksFinding(root: string, x: GitleaksResult, sourceSnippet: string): IncomingFinding {
  return {
    scanner: "gitleaks",
    ruleId: x.RuleID,
    filePath: rel(root, x.File),
    startLine: x.StartLine,
    endLine: x.EndLine,
    snippet: redact(sourceSnippet),
    message: redact(x.Description),
    severity: "unknown",
  };
}

async function gitleaks(root: string): Promise<IncomingFinding[] | ExecResult> {
  // --redact keeps the secret value out of the report itself.
  const r = await run("gitleaks", ["dir", ".", "--report-format", "json", "--report-path", "-", "--redact", "--no-banner", "--log-level", "error"], root);
  if (r.missing || r.error) return r;
  const data = JSON.parse(r.stdout || "[]") as GitleaksResult[];
  return Promise.all(
    data.map(async (x) => gitleaksFinding(root, x, await snippet(root, x.File, x.StartLine, x.EndLine))),
  );
}

interface OsvVulnerability {
  id: string;
  summary?: string;
  database_specific?: { severity?: string | null };
}

export function osvFinding(root: string, manifest: string, pkg: { name: string; version: string }, v: OsvVulnerability): IncomingFinding {
  return {
    scanner: "osv",
    ruleId: v.id,
    filePath: rel(root, manifest),
    // OSV reports package-level findings without source lines. D1 requires non-null
    // line numbers, so retain the manifest path and use line 1 as a placeholder.
    startLine: 1,
    endLine: 1,
    snippet: redact(`${pkg.name}@${pkg.version}`),
    message: redact(v.summary ?? v.id),
    severity: normalizeSeverity(v.database_specific?.severity),
  };
}

async function osv(root: string): Promise<IncomingFinding[] | ExecResult> {
  const r = await run("osv-scanner", ["scan", "source", "-r", "--format", "json", "."], root);
  if (r.missing || r.error) return r;
  const data = JSON.parse(r.stdout) as {
    results?: {
      source: { path: string };
      packages: { package: { name: string; version: string }; vulnerabilities?: OsvVulnerability[] }[];
    }[];
  };
  const out: IncomingFinding[] = [];
  for (const res of data.results ?? []) {
    for (const p of res.packages) {
      for (const v of p.vulnerabilities ?? []) {
        out.push(osvFinding(root, res.source.path, p.package, v));
      }
    }
  }
  return out;
}

interface CheckovFailedCheck {
  check_id: string;
  check_name: string;
  file_path: string;
  absolute_file_path?: string;
  file_line_range: [number, number];
  severity?: string | null;
}

interface CheckovReport {
  results?: { failed_checks?: CheckovFailedCheck[] };
}

function checkovPath(root: string, c: CheckovFailedCheck): string {
  if (c.absolute_file_path) return c.absolute_file_path;
  // Checkov's file_path can have a leading slash relative to its scan directory.
  // Preserve native absolute paths within the workspace and drive-qualified paths.
  const relative = path.relative(path.resolve(root), c.file_path);
  if (c.file_path.startsWith("/") && !c.file_path.startsWith("//") &&
      (relative === ".." || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative))) {
    return path.join(root, c.file_path.slice(1));
  }
  return c.file_path;
}

export function checkovFinding(root: string, c: CheckovFailedCheck, sourceSnippet: string): IncomingFinding {
  const [start, end] = c.file_line_range;
  const startLine = Math.max(1, start);
  const endLine = Math.max(1, end);
  return {
    scanner: "checkov",
    ruleId: c.check_id,
    filePath: rel(root, checkovPath(root, c)),
    startLine,
    endLine,
    snippet: redact(sourceSnippet),
    message: redact(c.check_name),
    severity: normalizeSeverity(c.severity),
  };
}

async function checkov(root: string): Promise<IncomingFinding[] | ExecResult> {
  const r = await run("checkov", ["-d", ".", "-o", "json", "--quiet", "--compact"], root);
  if (r.missing || r.error) return r;
  const parsed = JSON.parse(r.stdout) as unknown;
  const reports = (Array.isArray(parsed) ? parsed : [parsed]) as CheckovReport[];
  const out: IncomingFinding[] = [];
  for (const rep of reports) {
    for (const c of rep.results?.failed_checks ?? []) {
      const [start, end] = c.file_line_range;
      out.push(checkovFinding(root, c, await snippet(root, checkovPath(root, c), Math.max(1, start), Math.max(1, end))));
    }
  }
  return out;
}

const RUNNERS: Record<Scanner, (root: string) => Promise<IncomingFinding[] | ExecResult>> = { semgrep, gitleaks, osv, checkov };

export async function runScanners(root: string, enabled: Scanner[]): Promise<ScanOutcome> {
  const outcome: ScanOutcome = { findings: [], skipped: [] };
  const results = await Promise.all(
    enabled.map(async (s) => {
      try {
        return { s, r: await RUNNERS[s](root) };
      } catch (e) {
        return { s, r: { stdout: "", missing: false, error: `could not parse output: ${String(e)}` } as ExecResult };
      }
    }),
  );
  for (const { s, r } of results) {
    if (Array.isArray(r)) outcome.findings.push(...r);
    else outcome.skipped.push({ scanner: s, reason: r.missing ? "not installed" : (r.error ?? "failed") });
  }
  return outcome;
}
