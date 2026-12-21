// In-memory D1 stand-in for the specific statements used by these route tests.
// SQL predicates are also asserted in tests where ownership/state matters.
import type { Role } from "../src/types";

export function securityFixture() {
  const users: Record<string, Role> = {
    "alice@example.test": "developer", "bob@example.test": "developer",
    "analyst@example.test": "analyst", "admin@example.test": "admin",
  };
  const scans = [{ id: "scan-a", created_by: "alice@example.test" }, { id: "scan-b", created_by: "bob@example.test" }];
  const findings = [{ id: "finding-a", scan_id: "scan-a", status: "analysed", fixed_snippet: null }];
  const incidents = [{ id: "incident-a", status: "open" }];
  const keys: Record<string, { id: string; user_email: string; role: Role; revoked?: boolean; expired?: boolean }> = {};
  const audit: { actor: unknown; action: unknown; subject: unknown; detail: unknown; hash: unknown }[] = [];
  const statements: { sql: string; values: unknown[] }[] = [];
  function prepare(raw: string) {
    const sql = raw.replace(/\s+/g, " ").trim();
    let values: unknown[] = [];
    const statement = {
      bind(...args: unknown[]) { values = args; statements.push({ sql, values }); return statement; },
      async first() {
        if (sql.startsWith("INSERT INTO users")) return { role: users[String(values[0])] ?? "developer" };
        if (sql.startsWith("SELECT k.id, k.user_email")) {
          const key = keys[String(values[0])];
          if (!sql.includes("k.revoked_at IS NULL") || !sql.includes("k.expires_at > datetime('now')"))
            throw new Error("Missing API key validity predicates");
          return key && !key.revoked && !key.expired ? { ...key, last_used_at: new Date().toISOString().slice(0, 19).replace("T", " ") } : null;
        }
        if (sql.startsWith("SELECT * FROM scans WHERE id")) return scans.find((s) => s.id === values[0]) ?? null;
        if (sql.startsWith("SELECT * FROM findings WHERE id")) return findings.find((f) => f.id === values[0]) ?? null;
        if (sql.startsWith("SELECT seq, hash FROM audit_log")) return audit.length ? { seq: audit.length, hash: audit.at(-1)?.hash } : null;
        throw new Error("Unexpected first: " + sql);
      },
      async all() {
        if (sql.includes("FROM scans s LEFT JOIN findings")) {
          return { results: sql.includes("WHERE s.created_by = ?1") ? scans.filter((s) => s.created_by === values[0]) : scans };
        }
        if (sql.startsWith("SELECT * FROM findings WHERE scan_id")) return { results: findings.filter((f) => f.scan_id === values[0]) };
        throw new Error("Unexpected all: " + sql);
      },
      async run() {
        if (sql.startsWith("INSERT INTO audit_log")) {
          audit.push({ actor: values[1], action: values[2], subject: values[3], detail: values[4], hash: values[6] });
        } else if (sql.startsWith("UPDATE findings SET status")) {
          const f = findings.find((item) => item.id === values[3]);
          if (f) f.status = String(values[0]);
        } else if (sql.startsWith("UPDATE incidents SET status")) {
          const incident = incidents.find((item) => item.id === values[2] && item.status === "open");
          if (!incident) return { meta: { changes: 0 } };
          incident.status = String(values[0]);
        } else throw new Error("Unexpected run: " + sql);
        return { meta: { changes: 1 } };
      },
    };
    return statement;
  }
  const env = {
    DEV_AUTH_BYPASS: "true", ADMIN_EMAILS: "admin@example.test", AUDIT_HMAC_KEY: "synthetic-test-audit-key-only",
    API_RATE_LIMITER: { limit: async () => ({ success: true }) },
    DB: { prepare, batch: async () => [] },
  } as unknown as Env;
  const ctx = { waitUntil: () => {} } as unknown as ExecutionContext;
  return { env, ctx, scans, findings, incidents, keys, audit, statements };
}
