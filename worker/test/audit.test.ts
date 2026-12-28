import { beforeEach, describe, expect, it } from "vitest";
import { appendAudit, verifyAudit } from "../src/audit";
import { createTestEnv, type TestEnv } from "./support/env";

describe("audit log", () => {
  let t: TestEnv;
  beforeEach(async () => {
    t = createTestEnv();
    for (const n of [1, 2, 3]) await appendAudit(t.env, "ana@example.com", "test.action", `item_${n}`, { n });
  });

  it("verifies an untouched chain", async () => {
    expect(await verifyAudit(t.env)).toEqual({ ok: true, rows: 3 });
  });

  it("refuses edits and deletes at database level", () => {
    expect(() => t.query("UPDATE audit_log SET actor = 'mallory' WHERE seq = 2")).toThrow();
    expect(() => t.query("DELETE FROM audit_log WHERE seq = 2")).toThrow();
  });

  it("detects an edited entry even if the triggers are removed", async () => {
    dropTriggers(t);
    t.query("UPDATE audit_log SET actor = 'mallory' WHERE seq = 2");
    expect(await verifyAudit(t.env)).toMatchObject({ ok: false, brokenAt: 2 });
  });

  it("detects a deleted entry", async () => {
    dropTriggers(t);
    t.query("DELETE FROM audit_log WHERE seq = 2");
    expect(await verifyAudit(t.env)).toMatchObject({ ok: false, brokenAt: 3 });
  });

  it("cannot be verified with a different signing key", async () => {
    const other = { ...t.env, AUDIT_HMAC_KEY: "another-unit-test-value" } as Env;
    expect(await verifyAudit(other)).toMatchObject({ ok: false, brokenAt: 1 });
  });

  it("refuses to sign with a missing or short key", async () => {
    await expect(appendAudit({ ...t.env, AUDIT_HMAC_KEY: "short" } as Env, "a", "b", "c")).rejects.toThrow(/AUDIT_HMAC_KEY/);
  });
});

function dropTriggers(t: TestEnv) {
  for (const { name } of t.query("SELECT name FROM sqlite_master WHERE type = 'trigger'")) t.query(`DROP TRIGGER ${name}`);
}
