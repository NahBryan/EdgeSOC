import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import worker from "../src/index";
import { addScan, addUser, createTestEnv, type TestEnv } from "./support/env";

let t: TestEnv;
let background: Promise<unknown>[];
beforeEach(() => {
  t = createTestEnv();
  background = [];
  vi.spyOn(console, "log").mockImplementation(() => {});
});

async function call(method: string, path: string, opts: { key?: string; headers?: HeadersInit; body?: unknown } = {}) {
  const headers = new Headers(opts.headers);
  if (opts.key) headers.set("Authorization", `Bearer ${opts.key}`);
  const ctx = { waitUntil: (p: Promise<unknown>) => background.push(p) } as unknown as ExecutionContext;
  const init = { method, headers, body: opts.body === undefined ? undefined : JSON.stringify(opts.body) };
  const res = await worker.fetch(new Request(`https://api.test${path}`, init), t.env, ctx);
  await Promise.all(background);
  return { status: res.status, body: (await res.json()) as Record<string, any> };
}

/** Interactive (dashboard) session, using the local-development sign-in. */
function session(email: string) {
  (t.env as { DEV_AUTH_BYPASS: string }).DEV_AUTH_BYPASS = "true";
  return `dev:${email}`;
}

const finding = {
  scanner: "semgrep",
  ruleId: "eval",
  filePath: "src/a.ts",
  startLine: 1,
  endLine: 1,
  snippet: `const password = "hunter2hunter2"`,
  message: "Avoid eval",
  severity: "ERROR",
};

describe("authentication", () => {
  it("answers health checks without sign-in, and nothing else", async () => {
    expect((await call("GET", "/health")).status).toBe(200);
    for (const path of ["/v1/me", "/v1/scans", "/v1/users", "/v1/audit"]) expect((await call("GET", path)).status).toBe(401);
  });

  it("accepts a valid API key and rejects unknown, revoked and expired ones", async () => {
    const key = await addUser(t, "dev@example.com", "developer");
    expect((await call("GET", "/v1/me", { key })).body).toEqual({ email: "dev@example.com", role: "developer", via: "api_key" });
    expect((await call("GET", "/v1/me", { key: "esk_unknown" })).status).toBe(401);
    t.query("UPDATE api_keys SET expires_at = datetime('now', '-1 minute')");
    expect((await call("GET", "/v1/me", { key })).status).toBe(401);
    t.query("UPDATE api_keys SET expires_at = NULL, revoked_at = datetime('now')");
    expect((await call("GET", "/v1/me", { key })).status).toBe(401);
  });

  it("ignores the development sign-in when it is switched off", async () => {
    expect((await call("GET", "/v1/me", { key: "dev:admin@example.com" })).status).toBe(401);
  });

  it("rate limits per user", async () => {
    const key = await addUser(t, "dev@example.com", "developer");
    t.limit.mockResolvedValue({ success: false });
    expect((await call("GET", "/v1/me", { key })).status).toBe(429);
    expect(t.limit).toHaveBeenCalledWith({ key: "dev@example.com" });
  });

  describe("Cloudflare Access tokens", () => {
    let sign: (claims: { aud?: string; iss?: string; exp?: string; email?: string }) => Promise<string>;
    let forged: string;
    let certs: unknown;

    beforeEach(async () => {
      // One signing key for the whole file: the Worker caches Access's public keys.
      shared ??= await generateKeyPair("RS256");
      certs = { keys: [{ ...(await exportJWK(shared.publicKey)), kid: "k1", alg: "RS256" }] };
      const make = (key: CryptoKey) => (c: { aud?: string; iss?: string; exp?: string; email?: string }) =>
        new SignJWT({ email: c.email ?? "Admin@Example.com" })
          .setProtectedHeader({ alg: "RS256", kid: "k1" })
          .setIssuer(c.iss ?? "https://team.example.com")
          .setAudience(c.aud ?? "test-aud")
          .setIssuedAt()
          .setExpirationTime(c.exp ?? "5m")
          .sign(key);
      sign = make(shared.privateKey);
      forged = await make((await generateKeyPair("RS256")).privateKey)({});
      vi.stubGlobal("fetch", vi.fn(async () => Response.json(certs)));
    });
    afterEach(() => vi.unstubAllGlobals());

    const me = (jwt: string) => call("GET", "/v1/me", { headers: { "Cf-Access-Jwt-Assertion": jwt } });

    it("signs people in and makes ADMIN_EMAILS admins, everyone else developers", async () => {
      expect((await me(await sign({}))).body).toEqual({ email: "admin@example.com", role: "admin", via: "access" });
      expect((await me(await sign({ email: "new@example.com" }))).body.role).toBe("developer");
    });

    it("rejects tokens for another app, another team, expired or forged", async () => {
      expect((await me(await sign({ aud: "other-app" }))).status).toBe(401);
      expect((await me(await sign({ iss: "https://evil.example.com" }))).status).toBe(401);
      expect((await me(await sign({ exp: "-1m" }))).status).toBe(401);
      expect((await me(forged)).status).toBe(401);
    });
  });
});
let shared: Awaited<ReturnType<typeof generateKeyPair>> | undefined;

describe("API keys", () => {
  it("shows a new key once, stores only its hash, and stops accepting it after revoking", async () => {
    const key = session("dev@example.com");
    const created = await call("POST", "/v1/keys", { key, body: { name: "Laptop", expiresInDays: 30 } });
    expect(created.status).toBe(201);
    expect(created.body.key).toMatch(/^esk_/);
    expect(JSON.stringify(t.query("SELECT * FROM api_keys"))).not.toContain(created.body.key);
    expect(JSON.stringify((await call("GET", "/v1/keys", { key })).body)).not.toContain(created.body.key);

    expect((await call("GET", "/v1/me", { key: created.body.key })).status).toBe(200);
    expect((await call("DELETE", `/v1/keys/${created.body.id}`, { key })).status).toBe(200);
    expect((await call("GET", "/v1/me", { key: created.body.key })).status).toBe(401);
  });

  it("cannot be used to manage keys or users", async () => {
    const key = await addUser(t, "boss@example.com", "admin");
    expect((await call("POST", "/v1/keys", { key, body: { name: "x" } })).status).toBe(403);
    expect((await call("GET", "/v1/users", { key })).status).toBe(403);
  });

  it("cannot be revoked by another user, and are limited to 10", async () => {
    await addUser(t, "dev@example.com", "developer");
    const other = session("other@example.com");
    expect((await call("DELETE", "/v1/keys/key_dev@example.com", { key: other })).status).toBe(404);
    for (let i = 0; i < 10; i++) expect((await call("POST", "/v1/keys", { key: other, body: { name: `k${i}` } })).status).toBe(201);
    expect((await call("POST", "/v1/keys", { key: other, body: { name: "k11" } })).status).toBe(409);
  });
});

describe("scans", () => {
  it("stores a scan, redacts secrets, keeps evidence and starts the agent", async () => {
    const key = await addUser(t, "dev@example.com", "developer");
    const res = await call("POST", "/v1/scans", { key, body: { repo: "shop", findings: [finding] } });
    expect(res.status).toBe(202);

    const [row] = t.query("SELECT snippet, status FROM findings");
    expect(row.status).toBe("pending");
    expect(row.snippet).toContain("[REDACTED]");
    expect(row.snippet).not.toContain("hunter2");
    expect(t.evidencePut).toHaveBeenCalledWith(`scans/${res.body.scanId}.json`, expect.any(String), expect.anything());
    expect(t.agentName).toHaveBeenCalledWith("repo:shop");
    expect(t.analyseScan).toHaveBeenCalledWith(res.body.scanId);
  });

  it("does not keep secrets in the evidence file either", async () => {
    const key = await addUser(t, "dev@example.com", "developer");
    await call("POST", "/v1/scans", { key, body: { repo: "shop", findings: [finding] } });
    expect(t.evidencePut.mock.calls[0][1]).not.toContain("hunter2");
  });

  it("masks the whole value on lines Gitleaks flagged, whatever its format", async () => {
    const key = await addUser(t, "dev@example.com", "developer");
    const leak = { ...finding, scanner: "gitleaks", snippet: 'connect("Zq8vFakeSecretValue77")' };
    await call("POST", "/v1/scans", { key, body: { repo: "shop", findings: [leak] } });
    expect(t.query("SELECT snippet FROM findings")[0].snippet).not.toContain("Zq8vFake");
    expect(t.evidencePut.mock.calls[0][1]).not.toContain("Zq8vFake");
  });

  it("rejects malformed uploads", async () => {
    const key = await addUser(t, "dev@example.com", "developer");
    const bad = { repo: "shop", findings: [{ ...finding, scanner: "unknown" }] };
    expect((await call("POST", "/v1/scans", { key, body: bad })).status).toBe(400);
    expect(t.query("SELECT * FROM scans")).toHaveLength(0);
  });

  it("shows developers only their own scans, analysts all of them", async () => {
    const dev = await addUser(t, "dev@example.com", "developer");
    const other = await addUser(t, "other@example.com", "developer");
    const analyst = await addUser(t, "ana@example.com", "analyst");
    addScan(t, { id: "s1", by: "dev@example.com" });
    expect((await call("GET", "/v1/scans/s1", { key: dev })).body.findings).toHaveLength(1);
    expect((await call("GET", "/v1/scans/s1", { key: other })).status).toBe(404);
    expect((await call("GET", "/v1/scans", { key: other })).body.scans).toHaveLength(0);
    expect((await call("GET", "/v1/scans", { key: analyst })).body.scans).toHaveLength(1);
  });

  it("restarts only scans that were stuck in the queue", async () => {
    for (const id of ["stuck", "fresh", "finished", "ancient"]) addScan(t, { id, by: "dev@example.com" });
    t.query("UPDATE scans SET created_at = datetime('now', '-20 minutes') WHERE id != 'fresh'");
    t.query("UPDATE scans SET status = 'done' WHERE id = 'finished'");
    t.query("UPDATE scans SET created_at = datetime('now', '-3 days') WHERE id = 'ancient'");
    await worker.scheduled({} as ScheduledController, t.env);
    expect(t.analyseScan.mock.calls).toEqual([["stuck"]]);
  });
});

describe("approval gates", () => {
  const decide = (key: string, path: string, decision: string) =>
    call("POST", `/v1/${path}/decision`, { key, body: { decision, reason: "test" } });

  it("lets the scan's owner decide once, and records who did", async () => {
    const dev = await addUser(t, "dev@example.com", "developer");
    addScan(t, { id: "s1", by: "dev@example.com" });
    expect((await decide(dev, "findings/s1_f000", "approve")).status).toBe(409); // not analysed yet
    t.query("UPDATE findings SET status = 'analysed', fixed_snippet = 'JSON.parse(x)'");
    expect((await decide(dev, "findings/s1_f000", "approve")).status).toBe(200);
    expect((await decide(dev, "findings/s1_f000", "reject")).status).toBe(409);
    expect(t.query("SELECT status, decided_by FROM findings")[0]).toEqual({ status: "approved", decided_by: "dev@example.com" });
    expect(t.query("SELECT actor FROM audit_log WHERE action = 'fix.approved'")).toEqual([{ actor: "dev@example.com" }]);
    expect(t.upsert).toHaveBeenCalledTimes(1); // approved fix becomes knowledge
  });

  it("does not let a developer decide on someone else's finding", async () => {
    const other = await addUser(t, "other@example.com", "developer");
    addScan(t, { id: "s1", by: "dev@example.com" });
    t.query("UPDATE findings SET status = 'analysed'");
    expect((await decide(other, "findings/s1_f000", "approve")).status).toBe(404);
    expect(t.query("SELECT status FROM findings")[0].status).toBe("analysed");
  });

  it("reserves incident playbooks for analysts and never executes them", async () => {
    const dev = await addUser(t, "dev@example.com", "developer");
    const analyst = await addUser(t, "ana@example.com", "analyst");
    expect((await decide(dev, "incidents/inc_demo_1", "approve")).status).toBe(403);
    expect((await decide(analyst, "incidents/inc_demo_1", "approve")).body).toMatchObject({ status: "approved", executed: false });
    expect((await decide(analyst, "incidents/inc_demo_1", "approve")).status).toBe(409);
  });
});

describe("administration", () => {
  it("keeps users, roles, seeding and audit verification for admins", async () => {
    const analyst = await addUser(t, "ana@example.com", "analyst");
    expect((await call("GET", "/v1/users", { key: analyst })).status).toBe(403);
    expect((await call("GET", "/v1/audit/verify", { key: analyst })).status).toBe(403);
    expect((await call("POST", "/v1/knowledge/seed", { key: analyst })).status).toBe(403);
    expect((await call("GET", "/v1/audit", { key: analyst })).status).toBe(200);
  });

  it("lets an admin change other people's roles but not their own", async () => {
    await addUser(t, "dev@example.com", "developer");
    const admin = session("admin@example.com");
    expect((await call("PATCH", "/v1/users/dev%40example.com", { key: admin, body: { role: "analyst" } })).status).toBe(200);
    expect(t.query("SELECT role FROM users WHERE email = 'dev@example.com'")[0].role).toBe("analyst");
    expect((await call("PATCH", "/v1/users/admin%40example.com", { key: admin, body: { role: "developer" } })).status).toBe(409);
    expect((await call("GET", "/v1/audit/verify", { key: admin })).body).toMatchObject({ ok: true });
  });
});
