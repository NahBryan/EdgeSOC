import { afterEach, describe, expect, it, vi } from "vitest";
import { runScanners } from "../../extension/src/scanners";
import { CreateScanBody, IncomingFinding } from "../src/types";

const mocks = vi.hoisted(() => ({
  exec: vi.fn(),
  read: vi.fn(),
}));

vi.mock("node:child_process", () => ({ execFile: mocks.exec }));
vi.mock("node:fs/promises", async (importOriginal) => ({
  ...await importOriginal<typeof import("node:fs/promises")>(),
  readFile: mocks.read,
}));

const secret = "AKIAABCDEFGHIJKLMNOP";
const root = process.cwd();

function reports(outputs: Record<string, unknown>) {
  mocks.exec.mockImplementation((cmd: string, _args: string[], _options: unknown,
    callback: (err: Error | null, stdout: string, stderr: string) => void) => {
    const value = outputs[cmd];
    if (value instanceof Error) callback(value, "", value.message);
    else callback(null, typeof value === "string" ? value : JSON.stringify(value), "");
  });
}

afterEach(() => vi.resetAllMocks());

describe("scanner payload compatibility", () => {
  it("validates all four scanners' findings with the actual Worker schema and redacts before submission", async () => {
    mocks.read.mockResolvedValue(`key = "${secret}"`);
    reports({
      semgrep: { results: [{ check_id: "sg", path: "src/a.ts", start: { line: 1 }, end: { line: 1 },
        extra: { message: secret, severity: "CRITICAL" } }] },
      gitleaks: [{ RuleID: "gl", File: "src/a.ts", StartLine: 1, EndLine: 1, Description: secret }],
      "osv-scanner": { results: [{ source: { path: "package-lock.json" }, packages: [{
        package: { name: secret, version: "1" }, vulnerabilities: [{ id: "OSV-1", summary: secret,
          database_specific: { severity: "HIGH" } }],
      }] }] },
      checkov: { results: { failed_checks: [{ check_id: "ck", check_name: secret,
        file_path: "/main.tf", file_line_range: [1, 1], severity: "LOW" }] } },
    });
    const result = await runScanners(root, ["semgrep", "gitleaks", "osv", "checkov"]);
    expect(result.skipped).toEqual([]);
    expect(result.findings.map((f) => f.severity)).toEqual(["critical", "unknown", "high", "low"]);
    expect(result.findings).toHaveLength(4);
    expect(CreateScanBody.safeParse({ repo: "repo", findings: result.findings }).success).toBe(true);
    expect(JSON.stringify(result.findings)).not.toContain(secret);
    expect(mocks.exec).toHaveBeenCalledTimes(4);
  });

  it("isolates malformed JSON and process failures from successful scanners", async () => {
    reports({
      semgrep: "{broken",
      gitleaks: Object.assign(new Error("not found"), { code: "ENOENT" }),
      checkov: new Error("scanner failed"),
      "osv-scanner": { results: [] },
    });
    const result = await runScanners(root, ["semgrep", "gitleaks", "osv", "checkov"]);
    expect(result.findings).toEqual([]);
    expect(result.skipped.map((s) => s.scanner)).toEqual(["semgrep", "gitleaks", "checkov"]);
    expect(result.skipped[0].reason).toContain("could not parse output");
    expect(result.skipped[1].reason).toBe("not installed");
    expect(result.skipped[2].reason).toBe("scanner failed");
  });

  it("identifies incomplete and oversized scanner fields rejected by the Worker", async () => {
    mocks.read.mockResolvedValue("source");
    reports({ gitleaks: [
      { RuleID: "gl", File: "a.ts", StartLine: 0, EndLine: 1, Description: "message" },
      { RuleID: "x".repeat(201), File: "a.ts", StartLine: 1, EndLine: 1, Description: "message" },
    ] });
    const { findings } = await runScanners(root, ["gitleaks"]);
    expect(findings).toHaveLength(2);
    expect(findings.every((f) => !IncomingFinding.safeParse(f).success)).toBe(true);
    expect(CreateScanBody.safeParse({ repo: "repo", findings }).success).toBe(false);
    expect(IncomingFinding.safeParse({ ...findings[1], ruleId: undefined }).success).toBe(false);
  });

  it("isolates incomplete result objects that throw during normalization", async () => {
    reports({
      semgrep: { results: [{ check_id: "sg", path: "a.ts" }] },
      checkov: { results: { failed_checks: [{ check_id: "ck" }] } },
      "osv-scanner": { results: [] },
    });
    const result = await runScanners(root, ["semgrep", "checkov", "osv"]);
    expect(result.findings).toEqual([]);
    expect(result.skipped.map((s) => s.scanner)).toEqual(["semgrep", "checkov"]);
    expect(result.skipped.every((s) => s.reason.includes("could not parse output"))).toBe(true);
  });

  it("documents that the schema does not enforce path containment or line ordering", () => {
    const finding = { scanner: "semgrep", ruleId: "sg", filePath: "../outside.ts", startLine: 5,
      endLine: 1, snippet: "", message: "", severity: "unknown" };
    expect(IncomingFinding.safeParse(finding).success).toBe(true);
  });

  it("documents that duplicates are accepted and the Worker limits a scan to 500 findings", async () => {
    const finding = { scanner: "osv", ruleId: "OSV-1", filePath: "lockfile", startLine: 1,
      endLine: 1, snippet: "pkg@1", message: "issue", severity: "unknown" };
    expect(CreateScanBody.safeParse({ repo: "repo", findings: [finding, finding] }).success).toBe(true);
    expect(CreateScanBody.safeParse({ repo: "repo", findings: Array(501).fill(finding) }).success).toBe(false);
  });
});
