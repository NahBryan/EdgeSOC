import { describe, expect, it } from "vitest";
import { z } from "zod";
import { sanitizeScanBody } from "../src/redact";
import { CreateScanBody, type IncomingFinding } from "../src/types";

type ScanBody = z.infer<typeof CreateScanBody>;

const finding = (overrides: Partial<IncomingFinding> = {}): IncomingFinding => {
  const base: IncomingFinding = {
    scanner: "semgrep",
    ruleId: "rule-1",
    filePath: "src/index.ts",
    startLine: 1,
    endLine: 2,
    snippet: "const total = items.reduce((a, b) => a + b.price, 0);",
    message: "ordinary finding message",
    severity: "high",
  };
  return Object.assign(base, overrides);
};

const body = (findings: IncomingFinding[] = [finding()]): ScanBody => ({
  repo: "my-repo",
  commitSha: "abc123def456",
  findings,
});

describe("sanitizeScanBody", () => {
  it("redacts secrets in snippets before evidence storage", () => {
    const out = sanitizeScanBody(
      body([finding({ snippet: 'const key = "AKIAABCDEFGHIJKLMNOP";' })]),
    );
    expect(out.findings[0].snippet).not.toContain("AKIAABCDEFGHIJKLMNOP");
    expect(out.findings[0].snippet).toContain("[REDACTED]");
  });

  it("redacts secrets in messages before evidence storage", () => {
    const out = sanitizeScanBody(
      body([finding({ message: "token: ghp_abcdefghijklmnopqrstuvwxyz0123456789AB" })]),
    );
    expect(out.findings[0].message).not.toContain("ghp_abcdefghijklmnopqrstuvwxyz0123456789AB");
    expect(out.findings[0].message).toContain("[REDACTED]");
  });

  it("redacts both snippet and message secrets in the same finding", () => {
    const out = sanitizeScanBody(
      body([
        finding({
          snippet: 'password = "hunter2hunter2"',
          message: "leaks sk-ant-abcdefghijklmnopqrst",
        }),
      ]),
    );
    expect(out.findings[0].snippet).not.toContain("hunter2hunter2");
    expect(out.findings[0].snippet).toContain("[REDACTED]");
    expect(out.findings[0].message).not.toContain("sk-ant-abcdefghijklmnopqrst");
    expect(out.findings[0].message).toContain("[REDACTED]");
  });

  it("preserves structure and non-sensitive information", () => {
    const out = sanitizeScanBody(
      body([finding({ snippet: 'const key = "AKIAABCDEFGHIJKLMNOP";' })]),
    );
    expect(out.repo).toBe("my-repo");
    expect(out.commitSha).toBe("abc123def456");
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0].scanner).toBe("semgrep");
    expect(out.findings[0].ruleId).toBe("rule-1");
    expect(out.findings[0].filePath).toBe("src/index.ts");
    expect(out.findings[0].startLine).toBe(1);
    expect(out.findings[0].endLine).toBe(2);
    expect(out.findings[0].severity).toBe("high");
  });

  it("does not mutate the original validated body", () => {
    const input = body([
      finding({
        snippet: 'const key = "AKIAABCDEFGHIJKLMNOP";',
        message: "token: ghp_abcdefghijklmnopqrstuvwxyz0123456789AB",
      }),
    ]);
    sanitizeScanBody(input);
    expect(input.findings[0].snippet).toContain("AKIAABCDEFGHIJKLMNOP");
    expect(input.findings[0].message).toContain("ghp_abcdefghijklmnopqrstuvwxyz0123456789AB");
  });

  it("leaves findings without secrets unchanged", () => {
    const out = sanitizeScanBody(body([finding()]));
    expect(out.findings[0].snippet).toBe(finding().snippet);
    expect(out.findings[0].message).toBe(finding().message);
  });

  it("handles an empty findings array", () => {
    const out = sanitizeScanBody(body([]));
    expect(out.findings).toEqual([]);
    expect(out.repo).toBe("my-repo");
  });
});
