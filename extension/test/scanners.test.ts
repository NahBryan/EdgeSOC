import { strict as assert } from "node:assert";
import * as path from "node:path";
import { test } from "node:test";
import { checkovFinding, gitleaksFinding, normalizeSeverity, osvFinding, semgrepFinding } from "../src/scanners";

const root = path.resolve("workspace");
const secret = "AKIAABCDEFGHIJKLMNOP";
const text = `credential ${secret}`;

test("normalizes severity without inventing or lowering it", () => {
  for (const [input, expected] of [
    [" CRITICAL ", "critical"], ["High", "high"], ["medium", "medium"],
    [" LOW ", "low"], ["INFO", "info"], ["Error", "high"],
    ["warning", "medium"], [" hint ", "info"], [null, "unknown"],
    [undefined, "unknown"], ["", "unknown"], ["severe", "unknown"], ["constructor", "unknown"],
  ] as const) {
    assert.equal(normalizeSeverity(input), expected);
  }
});

test("Semgrep and Gitleaks normalize paths and redact finding text", () => {
  const semgrep = semgrepFinding(root, {
    check_id: "rule", path: path.join(root, "src", "a.ts"),
    start: { line: 2 }, end: { line: 3 }, extra: { message: text, severity: "critical" },
  }, text);
  assert.equal(semgrep.filePath, "src/a.ts");
  assert.equal(semgrep.severity, "critical");
  assert.equal(semgrep.message, "credential [REDACTED]");
  assert.equal(semgrep.snippet, "credential [REDACTED]");
  const leak = gitleaksFinding(root, {
    RuleID: "leak", File: "src/a.ts", StartLine: 2, EndLine: 2, Description: text,
  }, text);
  assert.equal(leak.filePath, "src/a.ts");
  assert.equal(leak.severity, "unknown");
  assert.equal(leak.message, "credential [REDACTED]");
  assert.equal(leak.snippet, "credential [REDACTED]");
});

test("OSV retains the manifest and line 1 for package findings", () => {
  const finding = osvFinding(root, path.join(root, "package-lock.json"),
    { name: secret, version: "1.0" }, { id: "OSV-1", summary: text, database_specific: { severity: " Critical " } });
  assert.equal(finding.filePath, "package-lock.json");
  assert.equal(finding.startLine, 1);
  assert.equal(finding.endLine, 1);
  assert.equal(finding.snippet, "[REDACTED]@1.0");
  assert.equal(finding.message, "credential [REDACTED]");
  assert.equal(finding.severity, "critical");
  assert.equal(osvFinding(root, "lockfile", { name: "pkg", version: "1" }, { id: "OSV-2" }).severity, "unknown");
  assert.equal(osvFinding(root, "lockfile", { name: "pkg", version: "1" },
    { id: "OSV-3", database_specific: { severity: "invalid" } }).severity, "unknown");
});

test("Checkov handles scan-relative and absolute paths and missing severity", () => {
  const check = { check_id: "CKV-1", check_name: text, file_path: "/infra/main.tf", file_line_range: [0, 4] as [number, number] };
  const finding = checkovFinding(root, check, text);
  assert.equal(finding.filePath, "infra/main.tf");
  assert.equal(finding.startLine, 1);
  assert.equal(finding.endLine, 4);
  assert.equal(finding.message, "credential [REDACTED]");
  assert.equal(finding.snippet, "credential [REDACTED]");
  assert.equal(finding.severity, "unknown");
  assert.equal(checkovFinding(root, { ...check, absolute_file_path: path.join(root, "infra", "main.tf"), severity: "HIGH" }, "").severity, "high");
  assert.equal(checkovFinding(root, { ...check, severity: "invalid" }, "").severity, "unknown");
  const outside = path.resolve(root, "..", "external.tf");
  assert.equal(checkovFinding(root, { ...check, absolute_file_path: outside }, "").filePath, outside.split(path.sep).join("/"));
});

test("relative traversal and absolute paths outside the workspace remain absolute", () => {
  const outside = path.resolve(root, "..", "external.ts");
  const input = { RuleID: "rule", File: "../external.ts", StartLine: 1, EndLine: 1, Description: "message" };
  assert.equal(gitleaksFinding(root, input, "").filePath, outside.split(path.sep).join("/"));
  assert.equal(gitleaksFinding(root, { ...input, File: outside }, "").filePath, outside.split(path.sep).join("/"));
});
