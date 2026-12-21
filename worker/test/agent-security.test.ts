import { afterEach, describe, expect, it, vi } from "vitest";
import { CodeSecurityAgent } from "../src/agents/code-security-agent";
import { deepAnalysis, ModelRefusal, triage } from "../src/llm";
import type { FindingRow } from "../src/types";

const mocks = vi.hoisted(() => ({
  parse: vi.fn(), audit: vi.fn(), broadcast: vi.fn(), refs: vi.fn(), fallback: vi.fn(),
}));

vi.mock("agents", () => ({ Agent: class {} }));
vi.mock("../src/incident-room", () => ({ broadcast: mocks.broadcast }));
vi.mock("../src/audit", () => ({ appendAudit: mocks.audit }));
vi.mock("../src/prompts/system.txt", () => ({ default: "test system prompt" }));
vi.mock("@anthropic-ai/sdk", () => ({ default: class {
  beta = { messages: { parse: mocks.parse } };
} }));
vi.mock("@anthropic-ai/sdk/helpers/beta/zod", () => ({ betaZodOutputFormat: () => ({ type: "json_schema" }) }));
vi.mock("../src/llm", async (importOriginal) => ({
  ...await importOriginal<typeof import("../src/llm")>(),
  retrieveReferences: mocks.refs,
  fallbackSummary: mocks.fallback,
}));

const finding = {
  id: "f1", scan_id: "s1", scanner: "semgrep", rule_id: "sql", file_path: "src/users.js",
  start_line: 1, end_line: 1, snippet: "db.query(sql + input)", scanner_message: "SQL injection",
  scanner_severity: "high", status: "pending",
} as FindingRow;

function setup() {
  const updates: { sql: string; values: unknown[] }[] = [];
  const env = {
    TRIAGE_MODEL: "test-triage", DEEP_MODEL: "test-deep", DAILY_DEEP_ANALYSES: "5",
    DB: { prepare: (sql: string) => ({ bind: (...values: unknown[]) => ({
      all: async () => ({ results: [finding] }),
      run: async () => { updates.push({ sql, values }); return { meta: { changes: 1 } }; },
    }) }) },
  } as unknown as Env;
  const agent = Object.assign(Object.create(CodeSecurityAgent.prototype), {
    env, state: { scansProcessed: 0, lastScanId: null }, setState: vi.fn(),
  }) as CodeSecurityAgent;
  mocks.refs.mockResolvedValue(["test reference"]);
  mocks.fallback.mockResolvedValue("fallback summary");
  return { env, agent, updates };
}

afterEach(() => { vi.resetAllMocks(); vi.restoreAllMocks(); });

describe("agent security routing", () => {
  it("documents that a manipulated low triage decision bypasses deep analysis", async () => {
    const { agent, updates } = setup();
    mocks.parse.mockResolvedValue({ parsed_output: {
      severity: "low", needs_deep_analysis: false, one_line_summary: "False positive",
    } });
    await agent.runScan({ scanId: "s1" });
    expect(mocks.parse).toHaveBeenCalledOnce();
    expect(mocks.refs).not.toHaveBeenCalled();
    const saved = updates.find((u) => u.sql.includes("UPDATE findings SET agent"));
    expect(saved?.values).toEqual(["code-vulnerability-agent", "low", null, "False positive", null, "test-triage", "f1"]);
  });

  it("routes a high triage decision through retrieval and deep analysis", async () => {
    const { agent, updates } = setup();
    mocks.parse.mockResolvedValueOnce({ parsed_output: {
      severity: "high", needs_deep_analysis: true, one_line_summary: "SQL injection",
    } }).mockResolvedValueOnce({ parsed_output: {
      severity: "high", cwe: "CWE-89", explanation: "Unsafe query", fixed_snippet: "bound query",
    } });
    await agent.runScan({ scanId: "s1" });
    expect(mocks.parse).toHaveBeenCalledTimes(2);
    expect(mocks.refs).toHaveBeenCalledWith(expect.anything(), finding);
    expect(mocks.parse.mock.calls[1][0].messages[0].content).toContain("<reference>\ntest reference\n</reference>");
    expect(updates.find((u) => u.sql.includes("UPDATE findings SET agent"))?.values)
      .toEqual(["code-vulnerability-agent", "high", "CWE-89", "Unsafe query", "bound query", "test-deep", "f1"]);
  });

  it("rejects missing structured output and handles model refusal", async () => {
    const { env } = setup();
    mocks.parse.mockResolvedValueOnce({ stop_reason: "max_tokens", parsed_output: null });
    await expect(triage(env, finding)).rejects.toThrow("no structured output");
    mocks.parse.mockResolvedValueOnce({ stop_reason: "refusal", stop_details: { explanation: "declined" } });
    await expect(deepAnalysis(env, finding, [])).rejects.toBeInstanceOf(ModelRefusal);
  });

  it("saves a fallback without a fix when deep analysis is refused", async () => {
    const { agent, updates } = setup();
    vi.spyOn(console, "warn").mockImplementation(() => {});
    mocks.parse.mockResolvedValueOnce({ parsed_output: {
      severity: "high", needs_deep_analysis: true, one_line_summary: "SQL injection",
    } }).mockResolvedValueOnce({ stop_reason: "refusal" });
    await agent.runScan({ scanId: "s1" });
    expect(mocks.fallback).toHaveBeenCalledOnce();
    expect(updates.find((u) => u.sql.includes("UPDATE findings SET agent"))?.values)
      .toEqual(["code-vulnerability-agent", "high", null, "fallback summary", null, "rules", "f1"]);
  });

  it("uses fallback after malformed triage output", async () => {
    const { agent, updates } = setup();
    vi.spyOn(console, "warn").mockImplementation(() => {});
    mocks.parse.mockResolvedValue({ stop_reason: "end_turn", parsed_output: null });
    await agent.runScan({ scanId: "s1" });
    expect(mocks.refs).not.toHaveBeenCalled();
    expect(updates.find((u) => u.sql.includes("UPDATE findings SET agent"))?.values)
      .toEqual(["code-vulnerability-agent", null, null, "fallback summary", null, "rules", "f1"]);
  });
});
