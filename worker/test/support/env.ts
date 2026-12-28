import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import { vi } from "vitest";
import { sha256Hex } from "../../src/auth";
import type { Role } from "../../src/types";

/** D1's API on top of an in-memory SQLite database created from the project's real migrations. */
export function createDb() {
  const sqlite = new DatabaseSync(":memory:");
  const dir = fileURLToPath(new URL("../../migrations/", import.meta.url).href);
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".sql")).sort()) {
    sqlite.exec(readFileSync(dir + file, "utf8"));
  }

  const statement = (sql: string, params: SQLInputValue[] = []) => {
    // node:sqlite treats D1's numbered parameters (?1) as named ones.
    const args: any[] = /\?\d/.test(sql) ? [Object.fromEntries(params.map((v, i) => [`?${i + 1}`, v]))] : params;
    const all = async () => ({ results: sqlite.prepare(sql).all(...args), success: true, meta: {} });
    return {
      bind: (...p: SQLInputValue[]) => statement(sql, p),
      all,
      first: async () => (await all()).results[0] ?? null,
      run: async () => ({ success: true, meta: { changes: Number(sqlite.prepare(sql).run(...args).changes) } }),
    };
  };
  const d1 = {
    prepare: (sql: string) => statement(sql),
    batch: async (stmts: { run(): Promise<unknown> }[]) => {
      sqlite.exec("BEGIN");
      try {
        const out = [];
        for (const s of stmts) out.push(await s.run());
        sqlite.exec("COMMIT");
        return out;
      } catch (e) {
        sqlite.exec("ROLLBACK");
        throw e;
      }
    },
  };
  /** Direct access for arranging data and checking results. */
  const query = <T = Record<string, any>>(sql: string, ...params: SQLInputValue[]) =>
    sqlite.prepare(sql).all(...params) as T[];
  return { d1, query };
}

export type GatewayRequest = {
  provider: string;
  endpoint: string;
  headers: Record<string, string>;
  query: { model: string; system: { text: string }[]; messages: { content: string }[]; [k: string]: unknown };
};

/** A Claude Messages API response carrying structured output. */
export function claudeReply(output: unknown, extra: Record<string, unknown> = {}): Response {
  return Response.json({
    id: "msg_test",
    type: "message",
    role: "assistant",
    model: "test",
    content: [{ type: "text", text: JSON.stringify(output) }],
    stop_reason: "end_turn",
    stop_sequence: null,
    usage: { input_tokens: 1, output_tokens: 1 },
    ...extra,
  });
}

export const claudeError = (status: number, message: string) =>
  Response.json({ type: "error", error: { type: "error", message } }, { status });

export function createTestEnv(overrides: Record<string, unknown> = {}) {
  const { d1, query } = createDb();
  const gatewayRun = vi.fn(async (_req: GatewayRequest): Promise<Response> => claudeError(500, "no reply configured"));
  const aiRun = vi.fn(async (_model: string, input: { text?: string[] }): Promise<unknown> =>
    input.text ? { data: input.text.map(() => [0.1, 0.2]) } : { response: "Fallback summary." },
  );
  const evidencePut = vi.fn(async (_key: string, _body: string) => ({}));
  const analyseScan = vi.fn(async (_scanId: string) => {});
  const agentName = vi.fn();
  const broadcasts: Record<string, unknown>[] = [];
  const upsert = vi.fn(async (_vectors: unknown[]) => ({}));
  const limit = vi.fn(async (_opts: { key: string }) => ({ success: true }));

  const env = {
    DB: d1,
    AI: { run: aiRun, gateway: vi.fn(() => ({ run: gatewayRun })) },
    KNOWLEDGE: { query: vi.fn(async () => ({ matches: [] })), upsert },
    EVIDENCE: { put: evidencePut },
    CODE_AGENT: { get: (name: string) => (agentName(name), { analyseScan }) },
    INCIDENT_ROOM: {
      idFromName: (n: string) => n,
      get: () => ({
        fetch: async (_url: string, init: { body: string }) => {
          broadcasts.push(JSON.parse(init.body));
          return new Response(null, { status: 204 });
        },
      }),
    },
    API_RATE_LIMITER: { limit },
    ACCESS_TEAM_DOMAIN: "team.example.com",
    ACCESS_AUD: "test-aud",
    ADMIN_EMAILS: "admin@example.com",
    AI_GATEWAY_ID: "edgesoc",
    TRIAGE_MODEL: "claude-haiku-5-5",
    DEEP_MODEL: "claude-opus-5-5",
    EMBEDDING_MODEL: "embed",
    FALLBACK_MODEL: "fallback",
    DAILY_DEEP_ANALYSES: "15",
    AUDIT_HMAC_KEY: "unit-test-audit-hmac-value",
    ANTHROPIC_API_KEY: "unit-test-value",
    DEV_AUTH_BYPASS: "false",
    ...overrides,
  } as unknown as Env;

  return { env, query, gatewayRun, aiRun, evidencePut, analyseScan, agentName, broadcasts, upsert, limit };
}

export type TestEnv = ReturnType<typeof createTestEnv>;

/** Creates a user with an API key and returns the key. */
export async function addUser(t: TestEnv, email: string, role: Role, key = `esk_${email}`): Promise<string> {
  t.query("INSERT INTO users (email, role) VALUES (?, ?)", email, role);
  t.query(
    "INSERT INTO api_keys (id, user_email, name, prefix, key_hash) VALUES (?, ?, 'test', 'esk_', ?)",
    `key_${email}`,
    email,
    await sha256Hex(key),
  );
  return key;
}

export function addScan(t: TestEnv, opts: { id: string; by: string; severities?: string[]; status?: string }): void {
  t.query("INSERT OR IGNORE INTO users (email, role) VALUES (?, 'developer')", opts.by);
  t.query(
    "INSERT INTO scans (id, repo, created_by, status) VALUES (?, 'shop', ?, ?)",
    opts.id,
    opts.by,
    opts.status ?? "queued",
  );
  (opts.severities ?? ["high"]).forEach((sev, i) =>
    t.query(
      `INSERT INTO findings (id, scan_id, scanner, rule_id, file_path, start_line, end_line, snippet, scanner_message,
         scanner_severity) VALUES (?, ?, 'semgrep', 'rule', 'src/a.ts', 1, 2, 'eval(x)', 'Avoid eval', ?)`,
      `${opts.id}_f${String(i).padStart(3, "0")}`,
      opts.id,
      sev,
    ),
  );
}
