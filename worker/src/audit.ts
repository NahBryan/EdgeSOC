/**
 * Hash-chained audit log. hash = HMAC-SHA256(key, prev_hash | at | actor | action | subject | detail).
 * The HMAC key lives in Workers Secrets, so someone with only D1 access cannot forge a valid chain.
 */

const GENESIS = "0".repeat(64);

async function hmacHex(key: string, message: string): Promise<string> {
  // Never sign with a missing or trivial key: that would make the chain forgeable.
  if (!key || key.length < 16) throw new Error("AUDIT_HMAC_KEY secret is missing or too short (min 16 chars)");
  const enc = new TextEncoder();
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(key),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, enc.encode(message));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function material(prev: string, at: string, actor: string, action: string, subject: string, detail: string) {
  return [prev, at, actor, action, subject, detail].join("|");
}

export async function appendAudit(
  env: Env,
  actor: string,
  action: string,
  subject: string,
  detail: Record<string, unknown> = {},
): Promise<void> {
  // Retry if two writers race for the same prev_hash; the unique seq ordering decides the winner.
  for (let attempt = 0; attempt < 3; attempt++) {
    const last = await env.DB.prepare("SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1").first<{
      seq: number;
      hash: string;
    }>();
    const prev = last?.hash ?? GENESIS;
    const at = new Date().toISOString();
    const detailJson = JSON.stringify(detail);
    const hash = await hmacHex(env.AUDIT_HMAC_KEY, material(prev, at, actor, action, subject, detailJson));
    // Insert only if the chain head is still what we read (guards concurrent appends).
    const res = await env.DB.prepare(
      `INSERT INTO audit_log (at, actor, action, subject, detail, prev_hash, hash)
       SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
       WHERE COALESCE((SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1), ?8) = ?6`,
    )
      .bind(at, actor, action, subject, detailJson, prev, hash, GENESIS)
      .run();
    if (res.meta.changes === 1) return;
  }
  throw new Error("audit append failed after retries");
}

export async function verifyAudit(env: Env): Promise<{ ok: boolean; rows: number; brokenAt?: number }> {
  const { results } = await env.DB.prepare(
    "SELECT seq, at, actor, action, subject, detail, prev_hash, hash FROM audit_log ORDER BY seq",
  ).all<{
    seq: number;
    at: string;
    actor: string;
    action: string;
    subject: string;
    detail: string;
    prev_hash: string;
    hash: string;
  }>();
  let prev = GENESIS;
  for (const r of results) {
    const expected = await hmacHex(env.AUDIT_HMAC_KEY, material(prev, r.at, r.actor, r.action, r.subject, r.detail));
    if (r.prev_hash !== prev || r.hash !== expected) return { ok: false, rows: results.length, brokenAt: r.seq };
    prev = r.hash;
  }
  return { ok: true, rows: results.length };
}
