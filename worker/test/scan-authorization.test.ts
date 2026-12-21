import { afterEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index";
import { sha256Hex } from "../src/auth";
import { securityFixture } from "./security-fixtures";

vi.mock("agents", () => ({ getAgentByName: vi.fn(async () => ({ analyseScan: vi.fn() })) }));
vi.mock("../src/agents/code-security-agent", () => ({ CodeSecurityAgent: class {} }));
vi.mock("../src/incident-room", () => ({ IncidentRoom: class {}, broadcast: vi.fn() }));

afterEach(() => vi.restoreAllMocks());

describe("scan and finding authorization", () => {
  it("validates API keys against the stored hash and rejects revoked keys", async () => {
    const { env, ctx, keys } = securityFixture();
    const valid = "esk_synthetic_valid";
    const revoked = "esk_synthetic_revoked";
    keys[await sha256Hex(valid)] = { id: "key-a", user_email: "alice@example.test", role: "developer" };
    keys[await sha256Hex(revoked)] = { id: "key-b", user_email: "alice@example.test", role: "developer", revoked: true };
    const get = (key: string) => worker.fetch(new Request("https://test/v1/scans/scan-a", {
      headers: { Authorization: "Bearer " + key },
    }), env, ctx);
    expect((await get(valid)).status).toBe(200);
    expect((await get(revoked)).status).toBe(401);
    expect((await get("esk_synthetic_unknown")).status).toBe(401);
  });

  it("rejects unauthenticated requests and disallows analyst scan creation", async () => {
    const { env, ctx, statements } = securityFixture();
    const anonymous = await worker.fetch(new Request("https://test/v1/scans"), env, ctx);
    expect(anonymous.status).toBe(401);
    const response = await worker.fetch(new Request("https://test/v1/scans", {
      method: "POST", headers: { Authorization: "Bearer dev:analyst@example.test" },
      body: JSON.stringify({ repo: "repo", findings: [] }),
    }), env, ctx);
    expect(response.status).toBe(403);
    expect(statements.some((s) => s.sql.startsWith("INSERT INTO scans"))).toBe(false);
  });

  it("limits developer scan lists and individual reads to their own scans", async () => {
    const { env, ctx, statements } = securityFixture();
    const get = (path: string, email = "alice@example.test") => worker.fetch(new Request("https://test" + path, {
      headers: { Authorization: "Bearer dev:" + email },
    }), env, ctx);
    const list = await get("/v1/scans");
    expect(list.status).toBe(200);
    expect(await list.json()).toMatchObject({ scans: [{ id: "scan-a" }] });
    expect(statements.some((s) => s.sql.includes("WHERE s.created_by = ?1") && s.values[0] === "alice@example.test")).toBe(true);
    expect((await get("/v1/scans/scan-a")).status).toBe(200);
    expect((await get("/v1/scans/scan-b")).status).toBe(404);
    expect((await get("/v1/scans/absent")).status).toBe(404);
    expect((await get("/v1/scans/scan-b", "analyst@example.test")).status).toBe(200);
  });

  it("rejects analyst finding decisions", async () => {
    const { env, ctx, findings, audit } = securityFixture();
    const response = await worker.fetch(new Request("https://test/v1/findings/finding-a/decision", {
      method: "POST", headers: { Authorization: "Bearer dev:analyst@example.test" },
      body: JSON.stringify({ decision: "approve" }),
    }), env, ctx);
    expect(response.status).toBe(403);
    expect(findings[0].status).toBe("analysed");
    expect(audit).toEqual([]);
  });

  it("documents the ownership gap: another developer can decide a finding by ID", async () => {
    const { env, ctx, findings, audit } = securityFixture();
    const response = await worker.fetch(new Request("https://test/v1/findings/finding-a/decision", {
      method: "POST", headers: { Authorization: "Bearer dev:bob@example.test" },
      body: JSON.stringify({ decision: "reject", reason: "test" }),
    }), env, ctx);
    expect(response.status).toBe(200);
    expect(findings[0].status).toBe("rejected");
    expect(audit[0]).toMatchObject({ actor: "bob@example.test", action: "fix.rejected", subject: "finding-a" });
    // No organization/tenant identifier exists on scans or findings in the current schema.
  });
});
