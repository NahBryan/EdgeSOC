import { describe, expect, it, vi } from "vitest";
import worker from "../src/index";
import { sha256Hex } from "../src/auth";
import { securityFixture } from "./security-fixtures";

vi.mock("agents", () => ({ getAgentByName: vi.fn() }));
vi.mock("../src/agents/code-security-agent", () => ({ CodeSecurityAgent: class {} }));
vi.mock("../src/incident-room", () => ({ IncidentRoom: class {}, broadcast: vi.fn() }));

describe("incident approval workflow", () => {
  it("documents that analyst API keys can approve without an interactive human session", async () => {
    const { env, ctx, keys, audit } = securityFixture();
    const key = "esk_synthetic_analyst";
    keys[await sha256Hex(key)] = { id: "key-analyst", user_email: "analyst@example.test", role: "analyst" };
    const response = await worker.fetch(new Request("https://test/v1/incidents/incident-a/decision", {
      method: "POST", headers: { Authorization: "Bearer " + key }, body: JSON.stringify({ decision: "approve" }),
    }), env, ctx);
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ status: "approved", executed: false });
    expect(audit[0]).toMatchObject({ actor: "analyst@example.test", action: "playbook.approved" });
  });

  it("requires an authorized decision and records approval without executing an action", async () => {
    const { env, ctx, incidents, audit } = securityFixture();
    const decide = (email: string) => worker.fetch(new Request("https://test/v1/incidents/incident-a/decision", {
      method: "POST", headers: { Authorization: "Bearer dev:" + email },
      body: JSON.stringify({ decision: "approve", reason: "Reviewed" }),
    }), env, ctx);
    expect((await decide("alice@example.test")).status).toBe(403);
    expect(incidents[0].status).toBe("open");
    expect(audit).toEqual([]);
    const approved = await decide("analyst@example.test");
    expect(approved.status).toBe(200);
    expect(await approved.json()).toMatchObject({ status: "approved", executed: false });
    expect(incidents[0].status).toBe("approved");
    expect(audit[0]).toMatchObject({ actor: "analyst@example.test", action: "playbook.approved", subject: "incident-a" });
    expect(JSON.parse(String(audit[0].detail))).toMatchObject({ reason: "Reviewed", simulated: true });
    expect(String(audit[0].hash)).toMatch(/^[0-9a-f]{64}$/);
  });

  it("records rejection and prevents a later approval of the closed decision", async () => {
    const { env, ctx, incidents, audit, statements } = securityFixture();
    const decide = (decision: string) => worker.fetch(new Request("https://test/v1/incidents/incident-a/decision", {
      method: "POST", headers: { Authorization: "Bearer dev:analyst@example.test" },
      body: JSON.stringify({ decision, reason: "Review outcome" }),
    }), env, ctx);
    const rejected = await decide("reject");
    expect(rejected.status).toBe(200);
    expect(await rejected.json()).toMatchObject({ status: "rejected", executed: false });
    expect((await decide("approve")).status).toBe(409);
    expect(incidents[0].status).toBe("rejected");
    expect(audit).toHaveLength(1);
    expect(audit[0]).toMatchObject({ actor: "analyst@example.test", action: "playbook.rejected" });
    expect(statements.filter((s) => s.sql.startsWith("UPDATE incidents SET status"))
      .every((s) => s.sql.includes("status = 'open'"))).toBe(true);
    const execute = await worker.fetch(new Request("https://test/v1/incidents/incident-a/execute", {
      method: "POST", headers: { Authorization: "Bearer dev:analyst@example.test" },
    }), env, ctx);
    expect(execute.status).toBe(404);
  });
});
