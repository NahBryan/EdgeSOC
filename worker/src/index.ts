import { getAgentByName } from "agents";
import { ZodError } from "zod";
import { appendAudit, verifyAudit } from "./audit";
import { API_KEY_PREFIX, AuthError, authenticate, requireInteractive, requireRole, sha256Hex } from "./auth";
import { broadcast } from "./incident-room";
import { KNOWLEDGE_SEED } from "./knowledge";
import { redact, redactFlaggedSecret } from "./redact";
import { putEvidence } from "./storage";
import {
  CreateKeyBody,
  CreateScanBody,
  DecisionBody,
  UpdateUserBody,
  type FindingRow,
  type User,
} from "./types";

export { CodeSecurityAgent } from "./agents/code-security-agent";
export { IncidentRoom } from "./incident-room";

const json = (data: unknown, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json" } });

const id = (prefix: string) => `${prefix}_${crypto.randomUUID().replaceAll("-", "").slice(0, 20)}`;

export default {
  /** Cron: restart recent scans that were stored but never picked up by their agent. */
  async scheduled(_event: ScheduledController, env: Env): Promise<void> {
    const { results } = await env.DB.prepare(
      `SELECT id, repo FROM scans WHERE status = 'queued'
         AND created_at < datetime('now', '-10 minutes') AND created_at > datetime('now', '-1 day')
       ORDER BY created_at LIMIT 5`,
    ).all<{ id: string; repo: string }>();
    for (const scan of results) {
      console.log(JSON.stringify({ msg: "restarting stuck scan", scanId: scan.id }));
      const agent = await getAgentByName(env.CODE_AGENT, `repo:${scan.repo}`);
      await agent.analyseScan(scan.id);
    }
  },

  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const started = Date.now();
    const url = new URL(request.url);
    let user: User | undefined;
    try {
      if (url.pathname === "/health") return json({ ok: true });

      user = await authenticate(request, env, ctx);

      // Cloudflare Rate Limiting binding, keyed per user.
      const { success } = await env.API_RATE_LIMITER.limit({ key: user.email });
      if (!success) return json({ error: "rate limited" }, 429);

      return await route(request, env, ctx, url, user);
    } catch (e) {
      if (e instanceof AuthError) return json({ error: e.message }, user ? 403 : 401);
      if (e instanceof ZodError) return json({ error: "invalid request", issues: e.issues }, 400);
      console.error(JSON.stringify({ msg: "unhandled", path: url.pathname, error: String(e) }));
      return json({ error: "internal error" }, 500);
    } finally {
      // Structured log line -> Workers Logs
      console.log(
        JSON.stringify({ path: url.pathname, method: request.method, user: user?.email, ms: Date.now() - started }),
      );
    }
  },
} satisfies ExportedHandler<Env>;

async function route(request: Request, env: Env, ctx: ExecutionContext, url: URL, user: User): Promise<Response> {
  const parts = url.pathname.split("/").filter(Boolean); // ["v1", ...]
  if (parts[0] !== "v1") return json({ error: "not found" }, 404);
  const [, resource, resId, action] = parts;
  const method = request.method;

  // ---- Account ----------------------------------------------------------------
  if (resource === "me" && method === "GET") {
    return json({ email: user.email, role: user.role, via: user.via });
  }

  if (resource === "keys" && !resId && method === "GET") {
    requireInteractive(user);
    const { results } = await env.DB.prepare(
      `SELECT id, name, prefix, created_at, last_used_at, expires_at, revoked_at FROM api_keys
       WHERE user_email = ? ORDER BY revoked_at IS NOT NULL, created_at DESC`,
    )
      .bind(user.email)
      .all();
    return json({ keys: results });
  }

  if (resource === "keys" && !resId && method === "POST") {
    requireInteractive(user);
    const body = CreateKeyBody.parse(await request.json());
    const active = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM api_keys WHERE user_email = ? AND revoked_at IS NULL",
    )
      .bind(user.email)
      .first<{ n: number }>();
    if ((active?.n ?? 0) >= 10) return json({ error: "limit of 10 active keys reached; revoke one first" }, 409);

    const bytes = crypto.getRandomValues(new Uint8Array(32));
    const secret = btoa(String.fromCharCode(...bytes)).replace(/[+/=]/g, "").slice(0, 40);
    const key = `${API_KEY_PREFIX}${secret}`;
    const keyId = id("key");
    const expires = body.expiresInDays
      ? new Date(Date.now() + body.expiresInDays * 86_400_000).toISOString().replace("T", " ").slice(0, 19)
      : null;
    await env.DB.prepare(
      "INSERT INTO api_keys (id, user_email, name, prefix, key_hash, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
      .bind(keyId, user.email, body.name, key.slice(0, 12), await sha256Hex(key), expires)
      .run();
    await appendAudit(env, user.email, "api_key.created", keyId, { name: body.name, expires });
    // The only time the full key is ever returned.
    return json({ id: keyId, name: body.name, key, expires_at: expires }, 201);
  }

  if (resource === "keys" && resId && !action && method === "DELETE") {
    requireInteractive(user);
    const res = await env.DB.prepare(
      `UPDATE api_keys SET revoked_at = datetime('now')
       WHERE id = ? AND revoked_at IS NULL AND (user_email = ? OR ? = 'admin')`,
    )
      .bind(resId, user.email, user.role)
      .run();
    if (res.meta.changes !== 1) return json({ error: "key not found or already revoked" }, 404);
    await appendAudit(env, user.email, "api_key.revoked", resId);
    return json({ ok: true });
  }

  if (resource === "usage" && method === "GET") {
    const day = new Date().toISOString().slice(0, 10);
    const row = await env.DB.prepare("SELECT triage_count, deep_count FROM usage_daily WHERE day = ?")
      .bind(day)
      .first<{ triage_count: number; deep_count: number }>();
    return json({
      day,
      triage: row?.triage_count ?? 0,
      deep: row?.deep_count ?? 0,
      deepCap: Number(env.DAILY_DEEP_ANALYSES) || 0,
      models: { triage: env.TRIAGE_MODEL, deep: env.DEEP_MODEL },
    });
  }

  if (resource === "scans" && !resId && method === "GET") {
    requireRole(user, "developer", "analyst");
    // Developers see their own scans; analysts and admins see everyone's.
    const mine = user.role === "developer";
    const { results } = await env.DB.prepare(
      `SELECT s.id, s.repo, s.created_by, s.status, s.created_at,
         COUNT(f.id) AS findings,
         SUM(f.severity IN ('high', 'critical')) AS serious,
         SUM(f.status = 'approved') AS approved
       FROM scans s LEFT JOIN findings f ON f.scan_id = s.id
       ${mine ? "WHERE s.created_by = ?1" : ""}
       GROUP BY s.id ORDER BY s.created_at DESC LIMIT 50`,
    )
      .bind(...(mine ? [user.email] : []))
      .all();
    return json({ scans: results });
  }

  // ---- Developer mode -------------------------------------------------------
  if (resource === "scans" && !resId && method === "POST") {
    requireRole(user, "developer");
    const body = CreateScanBody.parse(await request.json());
    const scanId = id("scan");
    // Second redaction pass before anything is stored (the extension redacts first).
    for (const f of body.findings) {
      f.snippet = f.scanner === "gitleaks" ? redactFlaggedSecret(f.snippet) : redact(f.snippet);
      f.message = redact(f.message);
    }

    // Keep the redacted upload as evidence in R2.
    const sarifKey = await putEvidence(env, `scans/${scanId}.json`, JSON.stringify(body));

    const stmts = [
      env.DB.prepare(
        "INSERT INTO scans (id, repo, commit_sha, created_by, status, sarif_key) VALUES (?, ?, ?, ?, 'queued', ?)",
      ).bind(scanId, body.repo, body.commitSha ?? null, user.email, sarifKey),
      ...body.findings.map((f) =>
        env.DB.prepare(
          `INSERT INTO findings (id, scan_id, scanner, rule_id, file_path, start_line, end_line, snippet,
             scanner_message, scanner_severity) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).bind(
          id("fnd"),
          scanId,
          f.scanner,
          f.ruleId,
          f.filePath,
          f.startLine,
          f.endLine,
          f.snippet,
          f.message,
          f.severity,
        ),
      ),
    ];
    await env.DB.batch(stmts);
    await appendAudit(env, user.email, "scan.created", scanId, { repo: body.repo, findings: body.findings.length });

    // One Agents SDK instance per repository.
    const agent = await getAgentByName(env.CODE_AGENT, `repo:${body.repo}`);
    await agent.analyseScan(scanId);

    return json({ scanId, status: "queued", room: scanId }, 202);
  }

  if (resource === "scans" && resId && !action && method === "GET") {
    requireRole(user, "developer", "analyst");
    const scan = await env.DB.prepare("SELECT * FROM scans WHERE id = ?").bind(resId).first<{ created_by: string }>();
    // Developers only see their own scans.
    if (!scan || (user.role === "developer" && scan.created_by !== user.email)) return json({ error: "not found" }, 404);
    const { results } = await env.DB.prepare(
      `SELECT * FROM findings WHERE scan_id = ?
       ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END`,
    )
      .bind(resId)
      .all<FindingRow>();
    return json({ scan, findings: results });
  }

  if (resource === "findings" && resId && action === "decision" && method === "POST") {
    requireRole(user, "developer");
    const body = DecisionBody.parse(await request.json());
    const f = await env.DB.prepare(
      "SELECT f.*, s.created_by FROM findings f JOIN scans s ON s.id = f.scan_id WHERE f.id = ?",
    )
      .bind(resId)
      .first<FindingRow & { created_by: string }>();
    // Developers only decide on findings from their own scans.
    if (!f || (user.role === "developer" && f.created_by !== user.email)) return json({ error: "not found" }, 404);
    if (f.status !== "analysed") return json({ error: `finding is ${f.status}` }, 409);

    const status = body.decision === "approve" ? "approved" : "rejected";
    await env.DB.prepare(
      "UPDATE findings SET status = ?, decided_by = ?, decided_at = datetime('now'), decision_reason = ? WHERE id = ?",
    )
      .bind(status, user.email, body.reason ?? null, resId)
      .run();
    await appendAudit(env, user.email, `fix.${status}`, resId, { reason: body.reason ?? null });
    await broadcast(env, f.scan_id, { type: "finding.decided", findingId: resId, status });

    // Approved fixes become knowledge for future analyses (Vectorize).
    if (status === "approved" && f.fixed_snippet) ctx.waitUntil(rememberFix(env, f));
    return json({ ok: true, status });
  }

  // ---- Analyst mode ---------------------------------------------------------
  if (resource === "incidents" && !resId && method === "GET") {
    requireRole(user, "analyst");
    const { results } = await env.DB.prepare(
      "SELECT * FROM incidents WHERE status = 'open' ORDER BY risk_score DESC LIMIT 100",
    ).all();
    return json({ incidents: results });
  }

  if (resource === "incidents" && resId && action === "decision" && method === "POST") {
    requireRole(user, "analyst");
    const body = DecisionBody.parse(await request.json());
    const status = body.decision === "approve" ? "approved" : "rejected";
    const res = await env.DB.prepare(
      "UPDATE incidents SET status = ?, decided_by = ?, decided_at = datetime('now') WHERE id = ? AND status = 'open'",
    )
      .bind(status, user.email, resId)
      .run();
    if (res.meta.changes !== 1) return json({ error: "incident not open" }, 409);
    // Prototype: response actions are recorded, not executed against a real EDR/IdP (see spec §8).
    await appendAudit(env, user.email, `playbook.${status}`, resId, { reason: body.reason ?? null, simulated: true });
    await broadcast(env, resId, { type: "incident.decided", incidentId: resId, status });
    return json({ ok: true, status, executed: false, note: "response actions are simulated in the prototype" });
  }

  // ---- Live rooms (Durable Objects) -------------------------------------------
  if (resource === "rooms" && resId && request.headers.get("Upgrade") === "websocket") {
    const stub = env.INCIDENT_ROOM.get(env.INCIDENT_ROOM.idFromName(resId));
    return stub.fetch(`https://room/ws?room=${encodeURIComponent(resId)}`, request);
  }

  // ---- Admin ------------------------------------------------------------------
  if (resource === "audit" && resId === "verify" && method === "GET") {
    requireRole(user, "admin");
    return json(await verifyAudit(env));
  }

  if (resource === "audit" && !resId && method === "GET") {
    requireRole(user, "analyst");
    const before = Number(url.searchParams.get("before")) || Number.MAX_SAFE_INTEGER;
    const { results } = await env.DB.prepare(
      "SELECT seq, at, actor, action, subject, detail FROM audit_log WHERE seq < ? ORDER BY seq DESC LIMIT 100",
    )
      .bind(before)
      .all();
    return json({ entries: results });
  }

  if (resource === "users" && !resId && method === "GET") {
    requireRole(user, "admin");
    requireInteractive(user);
    const { results } = await env.DB.prepare(
      `SELECT u.email, u.role, u.created_at, u.last_login_at,
         (SELECT COUNT(*) FROM api_keys k WHERE k.user_email = u.email AND k.revoked_at IS NULL) AS active_keys
       FROM users u ORDER BY u.created_at`,
    ).all();
    return json({ users: results });
  }

  if (resource === "users" && resId && method === "PATCH") {
    requireRole(user, "admin");
    requireInteractive(user);
    const target = decodeURIComponent(resId).toLowerCase();
    if (target === user.email) return json({ error: "you cannot change your own role" }, 409);
    const body = UpdateUserBody.parse(await request.json());
    const res = await env.DB.prepare("UPDATE users SET role = ? WHERE email = ?").bind(body.role, target).run();
    if (res.meta.changes !== 1) return json({ error: "user not found" }, 404);
    await appendAudit(env, user.email, "user.role_changed", target, { role: body.role });
    return json({ ok: true });
  }

  if (resource === "knowledge" && resId === "seed" && method === "POST") {
    requireRole(user, "admin");
    const vectors = await embedAll(
      env,
      KNOWLEDGE_SEED.map((k) => k.text),
    );
    await env.KNOWLEDGE.upsert(
      KNOWLEDGE_SEED.map((k, i) => ({ id: k.id, values: vectors[i], metadata: { text: k.text, kind: k.kind } })),
    );
    await appendAudit(env, user.email, "knowledge.seeded", "vectorize", { entries: KNOWLEDGE_SEED.length });
    return json({ ok: true, entries: KNOWLEDGE_SEED.length });
  }

  return json({ error: "not found" }, 404);
}

async function embedAll(env: Env, texts: string[]): Promise<number[][]> {
  const out = (await env.AI.run(env.EMBEDDING_MODEL as keyof AiModels, { text: texts } as never, {
    gateway: { id: env.AI_GATEWAY_ID },
  })) as unknown as { data: number[][] };
  return out.data;
}

async function rememberFix(env: Env, f: FindingRow): Promise<void> {
  const text = `Approved fix for ${f.rule_id} (${f.cwe ?? "no CWE"}): ${f.explanation ?? ""}\nFixed code:\n${f.fixed_snippet}`;
  const [values] = await embedAll(env, [text.slice(0, 2000)]);
  await env.KNOWLEDGE.upsert([{ id: `fix_${f.id}`, values, metadata: { text, kind: "approved_fix" } }]);
}
