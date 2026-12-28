import { beforeEach, describe, expect, it, vi } from "vitest";
import { CodeSecurityAgent } from "../src/agents/code-security-agent";
import { addScan, claudeError, claudeReply, createTestEnv, type GatewayRequest, type TestEnv } from "./support/env";

const DEEP = { severity: "high", cwe: "CWE-95", explanation: "eval runs input as code.", fixed_snippet: "JSON.parse(x)" };
const triageReply = (needsDeep: boolean) =>
  claudeReply({ severity: "high", needs_deep_analysis: needsDeep, one_line_summary: "Uses eval." });

type TestAgent = CodeSecurityAgent & { scheduled: { delay: number; method: string; payload: { scanId: string } }[] };
const newAgent = (t: TestEnv) => new (CodeSecurityAgent as unknown as new (env: Env) => TestAgent)(t.env);

/** Runs scheduled work until none is left; returns the number of outgoing AI requests made in each run. */
async function drain(t: TestEnv, agent: TestAgent): Promise<number[]> {
  const requests: number[] = [];
  const count = () => t.gatewayRun.mock.calls.length + t.aiRun.mock.calls.length;
  for (let job = agent.scheduled.shift(); job; job = agent.scheduled.shift()) {
    const before = count();
    await agent.runScan(job.payload);
    requests.push(count() - before);
    if (requests.length > 50) throw new Error("agent never finishes");
  }
  return requests;
}

describe("CodeSecurityAgent", () => {
  let t: TestEnv;
  beforeEach(() => {
    t = createTestEnv();
    vi.spyOn(console, "warn").mockImplementation(() => {});
    vi.spyOn(console, "error").mockImplementation(() => {});
  });

  it("triages, drafts a fix and only proposes it", async () => {
    addScan(t, { id: "s1", by: "dev@example.com" });
    t.gatewayRun.mockImplementation(async (r: GatewayRequest) =>
      r.query.model.includes("haiku") ? triageReply(true) : claudeReply(DEEP),
    );
    const agent = newAgent(t);
    await agent.analyseScan("s1");
    await drain(t, agent);

    expect(t.query("SELECT status, severity, cwe, fixed_snippet, analysed_by, decided_by FROM findings")[0]).toMatchObject({
      status: "analysed",
      severity: "high",
      cwe: "CWE-95",
      fixed_snippet: "JSON.parse(x)",
      analysed_by: "claude-opus-5-5",
      decided_by: null,
    });
    expect(t.query("SELECT status FROM scans")[0].status).toBe("done");
    expect(t.broadcasts.at(-1)).toMatchObject({ type: "scan.status", status: "done" });
  });

  // Regression: a 95-finding scan was handled in one run and hit Cloudflare's 50-requests-per-run limit.
  it("splits a large scan into runs that stay under 50 requests, even when every call fails", async () => {
    addScan(t, { id: "big", by: "dev@example.com", severities: Array(95).fill("low") });
    t.gatewayRun.mockImplementation(async () => claudeError(401, "nope"));
    const agent = newAgent(t);
    await agent.analyseScan("big");
    const perRun = await drain(t, agent);

    expect(perRun).toHaveLength(19);
    expect(Math.max(...perRun)).toBeLessThan(50);
    expect(t.query("SELECT COUNT(*) AS n FROM findings WHERE status = 'analysed'")[0].n).toBe(95);
    expect(t.query("SELECT detail FROM audit_log WHERE action = 'scan.analysed'")).toEqual([{ detail: '{"findings":95}' }]);
  });

  it("falls back to a plain summary when Claude is unavailable", async () => {
    addScan(t, { id: "s1", by: "dev@example.com" });
    t.gatewayRun.mockImplementation(async () => claudeError(401, "nope"));
    const agent = newAgent(t);
    await agent.analyseScan("s1");
    await drain(t, agent);
    expect(t.query("SELECT analysed_by, explanation, fixed_snippet FROM findings")[0]).toEqual({
      analysed_by: "rules",
      explanation: "Fallback summary.",
      fixed_snippet: null,
    });
  });

  it("spends the daily deep-analysis budget on the most severe findings", async () => {
    t = createTestEnv({ DAILY_DEEP_ANALYSES: "2" });
    addScan(t, { id: "s1", by: "dev@example.com", severities: ["low", "low", "low", "low", "low", "low", "critical", "high"] });
    t.gatewayRun.mockImplementation(async (r: GatewayRequest) =>
      r.query.model.includes("haiku") ? triageReply(true) : claudeReply(DEEP),
    );
    const agent = newAgent(t);
    await agent.analyseScan("s1");
    await drain(t, agent);

    const deep = t.query("SELECT scanner_severity FROM findings WHERE analysed_by = 'claude-opus-5-5'");
    expect(deep.map((r) => r.scanner_severity).sort()).toEqual(["critical", "high"]);
    expect(t.query("SELECT deep_count FROM usage_daily")[0].deep_count).toBe(2);
  });

  it("marks the scan failed instead of leaving it running when something breaks", async () => {
    addScan(t, { id: "s1", by: "dev@example.com" });
    t.gatewayRun.mockImplementation(async () => triageReply(false));
    t = { ...t, env: { ...t.env, AUDIT_HMAC_KEY: "" } as Env };
    const agent = newAgent(t);
    await agent.runScan({ scanId: "s1" });
    expect(t.query("SELECT status FROM scans")[0].status).toBe("failed");
  });
});
