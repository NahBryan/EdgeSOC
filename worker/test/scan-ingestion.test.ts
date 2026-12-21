import { afterEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index";

const mocks = vi.hoisted(() => ({
  analyse: vi.fn(), agent: vi.fn(), audit: vi.fn(), batch: vi.fn(), bind: vi.fn(), put: vi.fn(),
}));

vi.mock("agents", () => ({ getAgentByName: mocks.agent }));
vi.mock("../src/agents/code-security-agent", () => ({ CodeSecurityAgent: class {} }));
vi.mock("../src/incident-room", () => ({ IncidentRoom: class {}, broadcast: vi.fn() }));
vi.mock("../src/audit", () => ({ appendAudit: mocks.audit, verifyAudit: vi.fn() }));
vi.mock("../src/auth", () => ({
  API_KEY_PREFIX: "esk_", AuthError: class extends Error {},
  authenticate: async () => ({ email: "dev@example.test", role: "developer" }),
  requireRole: () => {}, requireInteractive: () => {}, sha256Hex: vi.fn(),
}));

const secret = "AKIAABCDEFGHIJKLMNOP";
const finding = { scanner: "semgrep", ruleId: "rule", filePath: "src/a.ts", startLine: 1,
  endLine: 2, snippet: `key ${secret}`, message: `leak ${secret}`, severity: "critical" };

function setup() {
  mocks.bind.mockImplementation((...values: unknown[]) => ({ values }));
  mocks.batch.mockResolvedValue([]);
  mocks.put.mockResolvedValue({});
  mocks.agent.mockResolvedValue({ analyseScan: mocks.analyse });
  mocks.analyse.mockResolvedValue(undefined);
  const env = {
    API_RATE_LIMITER: { limit: async () => ({ success: true }) },
    EVIDENCE: { put: mocks.put },
    DB: { prepare: () => ({ bind: mocks.bind }), batch: mocks.batch },
  } as unknown as Env;
  return async (body: unknown) => worker.fetch(new Request("https://example.test/v1/scans", {
    method: "POST", body: JSON.stringify(body),
  }), env, {} as ExecutionContext);
}

afterEach(() => { vi.resetAllMocks(); vi.restoreAllMocks(); });

describe("scan ingestion", () => {
  it("redacts direct uploads before evidence storage and D1 insertion", async () => {
    const post = setup();
    const response = await post({ repo: "repo", findings: [finding] });
    expect(response.status).toBe(202);
    const evidence = JSON.parse(mocks.put.mock.calls[0][1] as string);
    expect(evidence.findings[0].snippet).toBe("key [REDACTED]");
    expect(evidence.findings[0].message).toBe("leak [REDACTED]");
    expect(JSON.stringify(evidence)).not.toContain(secret);
    const findingBind = mocks.bind.mock.calls[1];
    expect(findingBind[7]).toBe("key [REDACTED]");
    expect(findingBind[8]).toBe("leak [REDACTED]");
    expect(mocks.batch).toHaveBeenCalledOnce();
    expect(mocks.analyse).toHaveBeenCalledOnce();
  });

  it("rejects invalid findings before storing evidence or writing to D1", async () => {
    const post = setup();
    const response = await post({ repo: "repo", findings: [{ ...finding, startLine: 0 }] });
    expect(response.status).toBe(400);
    expect(await response.json()).toMatchObject({ error: "invalid request" });
    expect(mocks.put).not.toHaveBeenCalled();
    expect(mocks.batch).not.toHaveBeenCalled();
    expect(mocks.agent).not.toHaveBeenCalled();
  });

  it("returns a failure when D1 rejects the batch and does not start analysis", async () => {
    const post = setup();
    vi.spyOn(console, "error").mockImplementation(() => {});
    mocks.batch.mockRejectedValue(new Error("D1 unavailable"));
    const response = await post({ repo: "repo", findings: [finding] });
    expect(response.status).toBe(500);
    expect(mocks.put).toHaveBeenCalledOnce();
    expect(mocks.agent).not.toHaveBeenCalled();
  });

  it("continues with D1 when evidence storage fails", async () => {
    const post = setup();
    vi.spyOn(console, "warn").mockImplementation(() => {});
    mocks.put.mockRejectedValue(new Error("storage unavailable"));
    const response = await post({ repo: "repo", findings: [finding] });
    expect(response.status).toBe(202);
    expect(mocks.batch).toHaveBeenCalledOnce();
    expect(mocks.bind.mock.calls[0][4]).toBeNull();
  });

  it("returns an error after persistence if analysis scheduling fails", async () => {
    const post = setup();
    vi.spyOn(console, "error").mockImplementation(() => {});
    mocks.analyse.mockRejectedValue(new Error("agent unavailable"));
    const response = await post({ repo: "repo", findings: [finding] });
    expect(response.status).toBe(500);
    expect(mocks.batch).toHaveBeenCalledOnce();
    expect(mocks.put).toHaveBeenCalledOnce();
  });
});
