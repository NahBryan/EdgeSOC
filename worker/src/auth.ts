import { createRemoteJWKSet, jwtVerify } from "jose";
import type { Role, User } from "./types";

/**
 * Two ways in:
 *  1. Dashboard (people): Cloudflare Zero Trust / Access signs the user in and redirects back; Access adds a
 *     signed JWT (`Cf-Access-Jwt-Assertion`), which the dashboard's Pages Function forwards to this Worker.
 *  2. VS Code extension / scripts: `Authorization: Bearer esk_...` API key created in the dashboard.
 * Roles come from the D1 `users` table; new users get the least-privileged role, and emails listed in
 * ADMIN_EMAILS become admins on first sign-in.
 */

export const API_KEY_PREFIX = "esk_";

let jwks: ReturnType<typeof createRemoteJWKSet> | undefined;

export class AuthError extends Error {}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function authenticate(request: Request, env: Env, ctx: ExecutionContext): Promise<User> {
  const bearer = request.headers.get("Authorization")?.replace(/^Bearer\s+/i, "");
  const accessJwt = request.headers.get("Cf-Access-Jwt-Assertion");
  // Browsers cannot set headers on WebSocket upgrades; allow a key as a query param there only.
  const wsToken =
    request.headers.get("Upgrade") === "websocket" ? new URL(request.url).searchParams.get("token") : null;

  const key = bearer?.startsWith(API_KEY_PREFIX) ? bearer : wsToken?.startsWith(API_KEY_PREFIX) ? wsToken : null;
  if (key) return authenticateApiKey(env, ctx, key);

  // Local development only: "dev:<email>". Never enabled in production (enforced by policy/wrangler.rego).
  const devToken = bearer ?? wsToken;
  if (String(env.DEV_AUTH_BYPASS) === "true" && devToken?.startsWith("dev:")) {
    return signIn(env, devToken.slice(4), "dev");
  }

  if (accessJwt) return signIn(env, await verifyAccessJwt(env, accessJwt), "access");
  throw new AuthError("missing credentials");
}

async function verifyAccessJwt(env: Env, token: string): Promise<string> {
  jwks ??= createRemoteJWKSet(new URL(`https://${env.ACCESS_TEAM_DOMAIN}/cdn-cgi/access/certs`));
  try {
    const { payload } = await jwtVerify(token, jwks, {
      issuer: `https://${env.ACCESS_TEAM_DOMAIN}`,
      audience: env.ACCESS_AUD,
    });
    if (typeof payload.email !== "string") throw new AuthError("token has no email claim");
    return payload.email;
  } catch (e) {
    if (e instanceof AuthError) throw e;
    throw new AuthError("invalid Access token");
  }
}

async function authenticateApiKey(env: Env, ctx: ExecutionContext, key: string): Promise<User> {
  const row = await env.DB.prepare(
    `SELECT k.id, k.user_email, k.last_used_at, u.role FROM api_keys k JOIN users u ON u.email = k.user_email
     WHERE k.key_hash = ? AND k.revoked_at IS NULL AND (k.expires_at IS NULL OR k.expires_at > datetime('now'))`,
  )
    .bind(await sha256Hex(key))
    .first<{ id: string; user_email: string; last_used_at: string | null; role: Role }>();
  if (!row) throw new AuthError("invalid or revoked API key");

  // Record usage at most once a minute per key, off the request path.
  if (!row.last_used_at || Date.now() - Date.parse(row.last_used_at + "Z") > 60_000) {
    ctx.waitUntil(
      env.DB.prepare("UPDATE api_keys SET last_used_at = datetime('now') WHERE id = ?").bind(row.id).run(),
    );
  }
  return { email: row.user_email, role: row.role, via: "api_key", keyId: row.id };
}

async function signIn(env: Env, rawEmail: string, via: "access" | "dev"): Promise<User> {
  const email = rawEmail.trim().toLowerCase();
  const admins = env.ADMIN_EMAILS.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  const initialRole: Role = admins.includes(email) ? "admin" : "developer";
  const row = await env.DB.prepare(
    `INSERT INTO users (email, role, last_login_at) VALUES (?, ?, datetime('now'))
     ON CONFLICT(email) DO UPDATE SET last_login_at = datetime('now')
     RETURNING role`,
  )
    .bind(email, initialRole)
    .first<{ role: Role }>();
  return { email, role: row?.role ?? "developer", via };
}

export function requireRole(user: User, ...allowed: Role[]): void {
  if (user.role !== "admin" && !allowed.includes(user.role)) throw new AuthError(`requires role ${allowed.join("/")}`);
}

/** Key management and admin actions need an interactive sign-in, not an API key. */
export function requireInteractive(user: User): void {
  if (user.via === "api_key") throw new AuthError("sign in to the dashboard to do this; API keys cannot manage keys");
}
