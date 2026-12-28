import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import * as path from "node:path";
import { redact, redactFlaggedSecret } from "../../worker/src/redact";
import type { IncomingFinding, Scanner } from "../../worker/src/types";

/**
 * Runs the local scanners (no network or AI needed) and normalizes their JSON output.
 * Every snippet is redacted on this machine before anything is sent to EdgeSOC.
 */

export interface ScanOutcome {
  findings: IncomingFinding[];
  skipped: { scanner: Scanner; reason: string }[];
}

interface ExecResult {
  stdout: string;
  missing: boolean;
  error?: string;
}

function exec(file: string, args: string[], cwd: string): Promise<ExecResult> {
  return new Promise((resolve) => {
    execFile(file, args, { cwd, maxBuffer: 64 * 1024 * 1024, timeout: 10 * 60 * 1000, windowsHide: true }, (err, stdout, stderr) => {
      const e = err as (NodeJS.ErrnoException & { code?: string | number }) | null;
      if (e?.code === "ENOENT") return resolve({ stdout: "", missing: true });
      // Scanners exit non-zero when they *find* something; only treat empty stdout as a failure.
      if (e && !stdout.trim()) return resolve({ stdout: "", missing: false, error: (stderr || e.message).slice(0, 500) });
      resolve({ stdout, missing: false });
    });
  });
}

/** True when cmd.exe could not find the `.cmd` launcher ("not recognized", exit code 9009). */
function cmdNotFound(r: ExecResult): boolean {
  return !!r.error && /is not recognized as an internal or external command|9009/.test(r.error);
}

async function run(cmd: string, args: string[], cwd: string): Promise<ExecResult> {
  const r = await exec(cmd, args, cwd);
  // On Windows, Python tools installed with pip/pipx (e.g. Checkov) are often `.cmd` launchers, which execFile
  // cannot start directly. Retry through cmd.exe. The arguments are fixed strings from this file (no user input),
  // so there is nothing for the shell to interpret.
  if (r.missing && process.platform === "win32") {
    const viaCmd = await exec("cmd.exe", ["/d", "/s", "/c", `${cmd}.cmd`, ...args], cwd);
    return cmdNotFound(viaCmd) ? { stdout: "", missing: true } : viaCmd;
  }
  return r;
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
  const abs = path.isAbsolute(file) ? file : path.join(root, file.replace(/^[/\\]/, ""));
  return path.relative(root, abs).split(path.sep).join("/");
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
  const data = JSON.parse(r.stdout) as {
    results: { check_id: string; path: string; start: { line: number }; end: { line: number }; extra: { message: string; severity: string } }[];
  };
  return Promise.all(
    data.results.map(async (x) => ({
      scanner: "semgrep" as const,
      ruleId: x.check_id,
      filePath: rel(root, x.path),
      startLine: x.start.line,
      endLine: x.end.line,
      snippet: await snippet(root, x.path, x.start.line, x.end.line),
      message: redact(x.extra.message),
      severity: x.extra.severity,
    })),
  );
}

async function gitleaks(root: string): Promise<IncomingFinding[] | ExecResult> {
  // --redact keeps the secret value out of the report itself.
  const r = await run("gitleaks", ["dir", ".", "--report-format", "json", "--report-path", "-", "--redact", "--no-banner", "--log-level", "error"], root);
  if (r.missing || r.error) return r;
  const data = JSON.parse(r.stdout || "[]") as { RuleID: string; File: string; StartLine: number; EndLine: number; Description: string }[];
  return Promise.all(
    data.map(async (x) => ({
      scanner: "gitleaks" as const,
      ruleId: x.RuleID,
      filePath: rel(root, x.File),
      startLine: x.StartLine,
      endLine: x.EndLine,
      snippet: redactFlaggedSecret(await snippet(root, x.File, x.StartLine, x.EndLine)),
      message: x.Description,
      severity: "high",
    })),
  );
}

async function osv(root: string): Promise<IncomingFinding[] | ExecResult> {
  const r = await run("osv-scanner", ["scan", "source", "-r", "--format", "json", "."], root);
  if (r.missing || r.error) return r;
  const data = JSON.parse(r.stdout) as {
    results?: {
      source: { path: string };
      packages: { package: { name: string; version: string }; vulnerabilities?: { id: string; summary?: string; database_specific?: { severity?: string } }[] }[];
    }[];
  };
  const out: IncomingFinding[] = [];
  for (const res of data.results ?? []) {
    for (const p of res.packages) {
      for (const v of p.vulnerabilities ?? []) {
        out.push({
          scanner: "osv",
          ruleId: v.id,
          filePath: rel(root, res.source.path),
          startLine: 1,
          endLine: 1,
          snippet: `${p.package.name}@${p.package.version}`,
          message: v.summary ?? v.id,
          severity: v.database_specific?.severity ?? "unknown",
        });
      }
    }
  }
  return out;
}

async function checkov(root: string): Promise<IncomingFinding[] | ExecResult> {
  const r = await run("checkov", ["-d", ".", "-o", "json", "--quiet", "--compact"], root);
  if (r.missing || r.error) return r;
  const parsed = JSON.parse(r.stdout) as unknown;
  const reports = (Array.isArray(parsed) ? parsed : [parsed]) as {
    results?: { failed_checks?: { check_id: string; check_name: string; file_path: string; file_line_range: [number, number]; severity?: string | null }[] };
  }[];
  const out: IncomingFinding[] = [];
  for (const rep of reports) {
    for (const c of rep.results?.failed_checks ?? []) {
      const [start, end] = c.file_line_range;
      out.push({
        scanner: "checkov",
        ruleId: c.check_id,
        filePath: rel(root, c.file_path),
        startLine: Math.max(1, start),
        endLine: Math.max(1, end),
        snippet: await snippet(root, c.file_path.replace(/^[/\\]/, ""), Math.max(1, start), Math.max(1, end)),
        message: c.check_name,
        severity: c.severity ?? "medium",
      });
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
